package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Native Windows patcher for all four Antigravity components:
//   - manager:   resources\bin\language_server.exe (x64 / arm64 PE gate)
//   - ide:       resources\app\out\main.js (isGoogleInternal JS gate + V8 cache clear)
//   - cli:       agy.exe (x64 / arm64 PE gate)
//   - extension: %USERPROFILE%\.gemini\bin\agy.exe (x64 hub PE gate)
//
// Each binary gate is matched strictly inside executable PE sections, exactly
// once, with verified pristine .agybak backups (supporting shared agy.exe and
// refreshing stale backups after app updates) and post-write verification.

type peSection struct{ start, end int }

type peByteMatcher struct {
	any   bool
	exact byte
	set   []byte
	lo    byte
	hi    byte
	isRng bool
}

func (m peByteMatcher) matches(b byte) bool {
	if m.any {
		return true
	}
	if m.isRng {
		return b >= m.lo && b <= m.hi
	}
	if len(m.set) > 0 {
		for _, v := range m.set {
			if b == v {
				return true
			}
		}
		return false
	}
	return b == m.exact
}

type pePattern struct {
	tokens       []peByteMatcher
	anchor       []byte
	anchorOffset int
}

// parsePEPattern parses space-separated tokens:
//   - "80"               exact hex byte
//   - "??" or "?"        any byte
//   - "[00-07]"          inclusive hex byte range
//   - "[03,23,43,...]"   explicit set of hex bytes
func parsePEPattern(spec string) pePattern {
	fields := strings.Fields(spec)
	tokens := make([]peByteMatcher, 0, len(fields))
	for _, field := range fields {
		switch {
		case field == "??" || field == "?":
			tokens = append(tokens, peByteMatcher{any: true})
		case strings.HasPrefix(field, "[") && strings.HasSuffix(field, "]"):
			inner := field[1 : len(field)-1]
			if strings.Contains(inner, "-") {
				parts := strings.SplitN(inner, "-", 2)
				lo := mustParseHexByte(parts[0])
				hi := mustParseHexByte(parts[1])
				tokens = append(tokens, peByteMatcher{isRng: true, lo: lo, hi: hi})
			} else {
				parts := strings.Split(inner, ",")
				set := make([]byte, 0, len(parts))
				for _, p := range parts {
					set = append(set, mustParseHexByte(p))
				}
				tokens = append(tokens, peByteMatcher{set: set})
			}
		default:
			tokens = append(tokens, peByteMatcher{exact: mustParseHexByte(field)})
		}
	}
	// Precompute the longest contiguous exact-byte run to accelerate scanning via bytes.Index.
	bestStart, bestLen := 0, 0
	curStart, curLen := 0, 0
	for i, tok := range tokens {
		if !tok.any && !tok.isRng && len(tok.set) == 0 {
			if curLen == 0 {
				curStart = i
			}
			curLen++
			if curLen > bestLen {
				bestStart = curStart
				bestLen = curLen
			}
		} else {
			curLen = 0
		}
	}
	var anchor []byte
	if bestLen > 0 {
		anchor = make([]byte, bestLen)
		for i := 0; i < bestLen; i++ {
			anchor[i] = tokens[bestStart+i].exact
		}
	}
	return pePattern{tokens: tokens, anchor: anchor, anchorOffset: bestStart}
}

func mustParseHexByte(s string) byte {
	v, err := strconv.ParseUint(strings.TrimSpace(s), 16, 8)
	if err != nil {
		panic("bad gate byte: " + s)
	}
	return byte(v)
}

func mustParseHexBytes(spec string) []byte {
	fields := strings.Fields(spec)
	out := make([]byte, 0, len(fields))
	for _, f := range fields {
		out = append(out, mustParseHexByte(f))
	}
	return out
}

// parseGatePattern is kept for backwards compatibility with existing tests.
func parseGatePattern(pattern string) ([]byte, []bool) {
	fields := strings.Fields(pattern)
	out := make([]byte, 0, len(fields))
	mask := make([]bool, 0, len(fields))
	for _, field := range fields {
		if field == "??" || field == "?" {
			out = append(out, 0)
			mask = append(mask, true)
			continue
		}
		out = append(out, mustParseHexByte(field))
		mask = append(mask, false)
	}
	return out, mask
}

type peGate struct {
	plain     pePattern
	patched   pePattern
	fix       []byte
	fixOffset int
	arch      string
	accept    func(data []byte, pos, secStart, secEnd int) bool
}

type peMultiGate struct {
	gates []*peGate
}

var (
	// Manager x64: cmp byte[rax+8],0 ; je ; mov rdx,[rsp+0x70] ; mov [rax+0x60],rdx
	// -> mov byte[rax+8],1 ; nop ; nop
	managerPEGateX64 = &peGate{
		plain:   parsePEPattern("80 78 08 00 74 ?? 48 8b 54 24 70 48 89 50 60"),
		patched: parsePEPattern("c6 40 08 01 90 90 48 8b 54 24 70 48 89 50 60"),
		fix:     mustParseHexBytes("c6 40 08 01 90 90"),
		arch:    "x64",
	}

	// Manager arm64: ldrb w3,[x0,#8] ; tbz w3,#0,skip ; ldp/stp context
	// -> mov w3,#1 ; strb w3,[x0,#8]
	managerPEGateARM64 = &peGate{
		plain:   parsePEPattern("03 20 40 39 [03,23,43,63,83,a3,c3,e3] ?? [00-07] 36 e3 13 48 a9 03 10 06 a9"),
		patched: parsePEPattern("23 00 80 52 03 20 00 39 e3 13 48 a9 03 10 06 a9"),
		fix:     mustParseHexBytes("23 00 80 52 03 20 00 39"),
		arch:    "arm64",
	}

	// CLI 1.4.0 x64 handleAuthResult:
	// test rcx,rcx ; je ; cmp byte[rcx+8],0 ; jne eligible ; mov rax,rcx ; nop ; call ; spills
	// -> test rcx,rcx ; nop at offset +9
	cliPEGateX64 = &peGate{
		plain: parsePEPattern(
			"48 85 c9 0f 84 ?? ?? ?? ?? " +
				"80 79 08 00 0f 85 ?? ?? ?? ?? " +
				"48 89 c8 90 e8 ?? ?? ?? ?? " +
				"48 89 84 24 e0 00 00 00 " +
				"48 89 9c 24 e8 00 00 00 " +
				"48 89 8c 24 f0 00 00 00"),
		patched: parsePEPattern(
			"48 85 c9 0f 84 ?? ?? ?? ?? " +
				"48 85 c9 90 0f 85 ?? ?? ?? ?? " +
				"48 89 c8 90 e8 ?? ?? ?? ?? " +
				"48 89 84 24 e0 00 00 00 " +
				"48 89 9c 24 e8 00 00 00 " +
				"48 89 8c 24 f0 00 00 00"),
		fix:       mustParseHexBytes("48 85 c9 90"),
		fixOffset: 9,
		arch:      "x64",
	}

	// CLI 1.4.0 arm64:
	// [preceded by cbnz x1,err ; cbz x0,eligible]
	// ldrb w2,[x0,#8] ; tbnz w2,#0,eligible ; bl ; stp x0-x7
	// -> mov w2,#1
	cliPEGateARM64 = &peGate{
		plain: parsePEPattern(
			"02 20 40 39 [02,22,42,62,82,a2,c2,e2] ?? [00-07] 37 " +
				"?? ?? ?? [94-97] " +
				"e0 87 0e a9 e2 8f 0f a9 e4 97 10 a9 e6 9f 11 a9"),
		patched: parsePEPattern(
			"22 00 80 52 [02,22,42,62,82,a2,c2,e2] ?? [00-07] 37 " +
				"?? ?? ?? [94-97] " +
				"e0 87 0e a9 e2 8f 0f a9 e4 97 10 a9 e6 9f 11 a9"),
		fix:    mustParseHexBytes("22 00 80 52"),
		arch:   "arm64",
		accept: cliARM64Context,
	}

	managerPEMultiGate   = &peMultiGate{gates: []*peGate{managerPEGateX64, managerPEGateARM64}}
	cliPEMultiGate       = &peMultiGate{gates: []*peGate{cliPEGateX64, cliPEGateARM64}}
	extensionPEMultiGate = &peMultiGate{gates: []*peGate{managerPEGateX64}}

	ideGatePlainRE      = regexp.MustCompile(`(resetIsTierGCPTos\(\),)this\.[A-Za-z_$0-9]+\.isGoogleInternal`)
	ideGatePatchedBytes = []byte("resetIsTierGCPTos(),true")
)

func cliARM64Context(data []byte, pos, secStart, _ int) bool {
	if pos-8 < secStart || pos > len(data) {
		return false
	}
	cbnzX1 := binary.LittleEndian.Uint32(data[pos-8 : pos-4])
	cbzX0 := binary.LittleEndian.Uint32(data[pos-4 : pos])
	return (cbnzX1&0xff00001f) == 0xb5000001 && (cbzX0&0xff00001f) == 0xb4000000
}

func peExecutableInfo(data []byte) ([]peSection, string, error) {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return nil, "", errors.New("не PE-образ")
	}
	lfanew := int(binary.LittleEndian.Uint32(data[0x3c:]))
	if lfanew <= 0 || lfanew+24 > len(data) || string(data[lfanew:lfanew+4]) != "PE\x00\x00" {
		return nil, "", errors.New("повреждён PE-заголовок")
	}
	machine := binary.LittleEndian.Uint16(data[lfanew+4:])
	var arch string
	switch machine {
	case 0x8664:
		arch = "x64"
	case 0xaa64:
		arch = "arm64"
	}
	sections := int(binary.LittleEndian.Uint16(data[lfanew+6:]))
	optSize := int(binary.LittleEndian.Uint16(data[lfanew+20:]))
	base := lfanew + 24 + optSize
	var raw []peSection
	for i := 0; i < sections; i++ {
		header := base + i*40
		if header+40 > len(data) {
			return nil, "", errors.New("повреждена таблица секций PE")
		}
		rawSize := int(binary.LittleEndian.Uint32(data[header+16:]))
		rawPtr := int(binary.LittleEndian.Uint32(data[header+20:]))
		flags := binary.LittleEndian.Uint32(data[header+36:])
		if flags&0x20000000 == 0 || rawSize == 0 {
			continue
		}
		start := rawPtr
		end := rawPtr + rawSize
		if start < 0 || start >= len(data) {
			continue
		}
		if end > len(data) {
			end = len(data)
		}
		if end > start {
			raw = append(raw, peSection{start: start, end: end})
		}
	}
	if len(raw) == 0 {
		return nil, "", errors.New("в PE нет исполняемых секций")
	}
	sort.Slice(raw, func(i, j int) bool {
		if raw[i].start != raw[j].start {
			return raw[i].start < raw[j].start
		}
		return raw[i].end < raw[j].end
	})
	var normalized []peSection
	for _, s := range raw {
		if len(normalized) > 0 && s.start <= normalized[len(normalized)-1].end {
			if s.end > normalized[len(normalized)-1].end {
				normalized[len(normalized)-1].end = s.end
			}
		} else {
			normalized = append(normalized, s)
		}
	}
	return normalized, arch, nil
}

func peRanges(data []byte) ([]peSection, error) {
	ranges, _, err := peExecutableInfo(data)
	return ranges, err
}

func peFindPattern(pat pePattern, data []byte, ranges []peSection, accept func([]byte, int, int, int) bool) []int {
	patLen := len(pat.tokens)
	if patLen == 0 {
		return nil
	}
	var hits []int
	for _, r := range ranges {
		if r.end-r.start < patLen {
			continue
		}
		if len(pat.anchor) > 0 {
			searchFrom := r.start + pat.anchorOffset
			searchEnd := r.end - (patLen - pat.anchorOffset - len(pat.anchor))
			for searchFrom+len(pat.anchor) <= searchEnd {
				idx := bytes.Index(data[searchFrom:searchEnd], pat.anchor)
				if idx < 0 {
					break
				}
				anchorPos := searchFrom + idx
				pos := anchorPos - pat.anchorOffset
				if peMatchesAt(pat.tokens, data, pos) && (accept == nil || accept(data, pos, r.start, r.end)) {
					hits = append(hits, pos)
				}
				searchFrom = anchorPos + 1
			}
		} else {
			for pos := r.start; pos+patLen <= r.end; pos++ {
				if peMatchesAt(pat.tokens, data, pos) && (accept == nil || accept(data, pos, r.start, r.end)) {
					hits = append(hits, pos)
				}
			}
		}
	}
	return hits
}

func peMatchesAt(tokens []peByteMatcher, data []byte, pos int) bool {
	for i, tok := range tokens {
		if !tok.matches(data[pos+i]) {
			return false
		}
	}
	return true
}

func (g *peGate) resolve(data []byte, ranges []peSection) (state string, writeOffset int, err error) {
	plain := peFindPattern(g.plain, data, ranges, g.accept)
	patched := peFindPattern(g.patched, data, ranges, g.accept)
	if len(plain) > 0 && len(patched) > 0 {
		return "", 0, errors.New("в файле найдены и патченная, и оригинальная сигнатуры")
	}
	if len(plain) > 1 || len(patched) > 1 {
		return "", 0, errors.New("сигнатура встречается несколько раз — патч отменён")
	}
	if len(plain) == 1 {
		return "unpatched", plain[0] + g.fixOffset, nil
	}
	if len(patched) == 1 {
		return "patched", patched[0] + g.fixOffset, nil
	}
	return "unsupported", 0, errors.New("сигнатура не найдена: версия Antigravity не поддерживается")
}

func (mg *peMultiGate) resolve(data []byte, ranges []peSection, arch string) (state string, writeOffset int, matched *peGate, err error) {
	type hit struct {
		state  string
		offset int
		gate   *peGate
	}
	var hits []hit
	for _, g := range mg.gates {
		if arch != "" && g.arch != "" && g.arch != arch {
			continue
		}
		st, off, gErr := g.resolve(data, ranges)
		if st == "unsupported" {
			continue
		}
		if gErr != nil {
			return "", 0, nil, gErr
		}
		hits = append(hits, hit{state: st, offset: off, gate: g})
	}
	if len(hits) > 1 {
		return "", 0, nil, errors.New("найдено несколько архитектурных сигнатур — патч отменён")
	}
	if len(hits) == 1 {
		return hits[0].state, hits[0].offset, hits[0].gate, nil
	}
	return "unsupported", 0, nil, errors.New("сигнатура не найдена: версия Antigravity не поддерживается")
}

// peGateState checks the manager PE gate (kept for direct unit tests).
func peGateState(data []byte) (string, int, error) {
	ranges, arch, err := peExecutableInfo(data)
	if err != nil {
		return "", 0, err
	}
	state, offset, _, err := managerPEMultiGate.resolve(data, ranges, arch)
	return state, offset, err
}

func ideGateState(data []byte) (string, error) {
	plainMatches := ideGatePlainRE.FindAllIndex(data, 2)
	patchedCount := bytes.Count(data, ideGatePatchedBytes)
	if len(plainMatches) > 0 && patchedCount > 0 {
		return "", errors.New("в файле найдены и патченная, и оригинальная сигнатуры")
	}
	if len(plainMatches) > 1 || patchedCount > 1 {
		return "", errors.New("сигнатура IDE встречается несколько раз — патч отменён")
	}
	if len(plainMatches) == 1 {
		return "unpatched", nil
	}
	if patchedCount == 1 {
		return "patched", nil
	}
	return "unsupported", errors.New("сигнатура IDE не найдена: версия Antigravity не поддерживается")
}

func ideApplyPatch(data []byte) ([]byte, error) {
	loc := ideGatePlainRE.FindSubmatchIndex(data)
	if len(loc) < 4 {
		return nil, errors.New("сигнатура IDE не найдена")
	}
	// Keep capture group 1 ("resetIsTierGCPTos(),") and replace the remainder with "true".
	out := make([]byte, 0, len(data))
	out = append(out, data[:loc[3]]...)
	out = append(out, []byte("true")...)
	out = append(out, data[loc[1]:]...)
	return out, nil
}

func ideWinCacheDirs() []string {
	var bases []string
	if profile := os.Getenv("USERPROFILE"); profile != "" {
		bases = append(bases, filepath.Join(profile, "scoop", "persist", "antigravity-ide", "data", "user-data"))
	}
	if appdata := os.Getenv("APPDATA"); appdata != "" {
		bases = append(bases, filepath.Join(appdata, "Antigravity IDE"))
	}
	var dirs []string
	for _, base := range bases {
		dirs = append(dirs,
			filepath.Join(base, "CachedData"),
			filepath.Join(base, "Code Cache", "js"),
		)
	}
	return dirs
}

func ideClearWinCaches() {
	for _, dir := range ideWinCacheDirs() {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			_ = os.RemoveAll(dir)
		}
	}
}

type winTargetSpec struct {
	id   string
	name string
	path string
	gate *peMultiGate // nil for JS IDE target
}

func antigravityWinRoots() []string {
	var raw []string
	for _, key := range []string{"LOCALAPPDATA", "ProgramW6432", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "APPDATA"} {
		if value := os.Getenv(key); value != "" {
			raw = append(raw, value, filepath.Join(value, "Programs"))
		}
	}
	if profile := os.Getenv("USERPROFILE"); profile != "" {
		raw = append(raw, filepath.Join(profile, "scoop", "apps"))
	}
	if scoop := os.Getenv("SCOOP"); scoop != "" {
		raw = append(raw, filepath.Join(scoop, "apps"))
	}
	raw = append(raw, antigravityWinRegInstallDirs()...)

	seen := make(map[string]struct{}, len(raw))
	var roots []string
	for _, r := range raw {
		if r == "" {
			continue
		}
		info, err := os.Stat(r)
		if err != nil || !info.IsDir() {
			continue
		}
		key := canonicalPathKey(r)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		roots = append(roots, r)
	}
	return roots
}

func canonicalPathKey(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		p = resolved
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	return strings.ToLower(filepath.Clean(p))
}

func antigravityWinDedupNewest(paths []string) []string {
	type entry struct {
		path    string
		modTime time.Time
	}
	seen := make(map[string]struct{}, len(paths))
	var entries []entry
	for _, p := range paths {
		if p == "" {
			continue
		}
		info, err := os.Stat(p)
		if err != nil || info.IsDir() {
			continue
		}
		key := canonicalPathKey(p)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		entries = append(entries, entry{path: p, modTime: info.ModTime()})
	}
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].modTime.Equal(entries[j].modTime) {
			return entries[i].modTime.After(entries[j].modTime)
		}
		return entries[i].path < entries[j].path
	})
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.path
	}
	return out
}

func antigravityWinFindMarker(roots []string, rel string) []string {
	var hits []string
	for _, root := range roots {
		for _, pattern := range []string{
			filepath.Join(root, "*ntigravity*", rel),
			filepath.Join(root, "*ntigravity*", "*", rel),
		} {
			matches, _ := filepath.Glob(pattern)
			hits = append(hits, matches...)
		}
		direct := filepath.Join(root, rel)
		if info, err := os.Stat(direct); err == nil && !info.IsDir() {
			hits = append(hits, direct)
		}
	}
	return antigravityWinDedupNewest(hits)
}

func antigravityWinCLICandidates(roots []string) []string {
	var hits []string
	for _, name := range []string{"agy.exe", "agy"} {
		if p, err := exec.LookPath(name); err == nil {
			if strings.EqualFold(filepath.Ext(p), ".exe") {
				hits = append(hits, p)
			}
		}
	}
	for _, root := range roots {
		for _, pattern := range []string{
			filepath.Join(root, "agy", "bin", "agy.exe"),
			filepath.Join(root, "agy", "*", "bin", "agy.exe"),
			filepath.Join(root, "agy*", "agy.exe"),
		} {
			matches, _ := filepath.Glob(pattern)
			hits = append(hits, matches...)
		}
	}
	return antigravityWinDedupNewest(hits)
}

func antigravityWinExtensionCandidates() []string {
	home := os.Getenv("USERPROFILE")
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home == "" {
		return nil
	}
	return antigravityWinDedupNewest([]string{
		filepath.Join(home, ".gemini", "bin", "agy.exe"),
	})
}

// antigravityPECandidates finds language_server.exe under standard Windows
// install roots, newest first.
func antigravityPECandidates() []string {
	if custom := os.Getenv("AI_GUARD_ANTIGRAVITY_APP"); custom != "" {
		info, err := os.Stat(custom)
		if err == nil && !info.IsDir() {
			return []string{custom}
		}
		if err == nil && info.IsDir() {
			return []string{filepath.Join(custom, "resources", "bin", "language_server.exe")}
		}
	}
	return antigravityWinFindMarker(antigravityWinRoots(), filepath.Join("resources", "bin", "language_server.exe"))
}

func antigravityWinResolveTargets() []winTargetSpec {
	// Per-target env overrides isolate discovery for tests and custom setups.
	explicit := map[string]string{
		"manager":   strings.TrimSpace(os.Getenv("AI_GUARD_ANTIGRAVITY_MANAGER")),
		"ide":       strings.TrimSpace(os.Getenv("AI_GUARD_ANTIGRAVITY_IDE")),
		"cli":       strings.TrimSpace(os.Getenv("AI_GUARD_ANTIGRAVITY_CLI")),
		"extension": strings.TrimSpace(os.Getenv("AI_GUARD_ANTIGRAVITY_EXTENSION")),
	}
	hasExplicit := false
	for _, v := range explicit {
		if v != "" {
			hasExplicit = true
			break
		}
	}
	if hasExplicit {
		var out []winTargetSpec
		for _, spec := range []winTargetSpec{
			{id: "manager", name: "Manager", path: explicit["manager"], gate: managerPEMultiGate},
			{id: "ide", name: "IDE", path: explicit["ide"], gate: nil},
			{id: "cli", name: "CLI", path: explicit["cli"], gate: cliPEMultiGate},
			{id: "extension", name: "Extension", path: explicit["extension"], gate: extensionPEMultiGate},
		} {
			if spec.path == "" {
				continue
			}
			if info, err := os.Stat(spec.path); err == nil && !info.IsDir() {
				out = append(out, spec)
			}
		}
		return out
	}

	// Single-app / single-file override (keeps existing tests isolated).
	if custom := strings.TrimSpace(os.Getenv("AI_GUARD_ANTIGRAVITY_APP")); custom != "" {
		info, err := os.Stat(custom)
		if err != nil {
			return nil
		}
		if !info.IsDir() {
			base := strings.ToLower(filepath.Base(custom))
			switch base {
			case "main.js":
				return []winTargetSpec{{id: "ide", name: "IDE", path: custom}}
			case "agy.exe", "agy":
				return []winTargetSpec{{id: "cli", name: "CLI", path: custom, gate: cliPEMultiGate}}
			default:
				return []winTargetSpec{{id: "manager", name: "Manager", path: custom, gate: managerPEMultiGate}}
			}
		}
		var out []winTargetSpec
		mgr := filepath.Join(custom, "resources", "bin", "language_server.exe")
		if fi, err := os.Stat(mgr); err == nil && !fi.IsDir() {
			out = append(out, winTargetSpec{id: "manager", name: "Manager", path: mgr, gate: managerPEMultiGate})
		}
		ide := filepath.Join(custom, "resources", "app", "out", "main.js")
		if fi, err := os.Stat(ide); err == nil && !fi.IsDir() {
			out = append(out, winTargetSpec{id: "ide", name: "IDE", path: ide})
		}
		return out
	}

	roots := antigravityWinRoots()
	var out []winTargetSpec
	if hits := antigravityWinFindMarker(roots, filepath.Join("resources", "bin", "language_server.exe")); len(hits) > 0 {
		out = append(out, winTargetSpec{id: "manager", name: "Manager", path: hits[0], gate: managerPEMultiGate})
	}
	if hits := antigravityWinFindMarker(roots, filepath.Join("resources", "app", "out", "main.js")); len(hits) > 0 {
		out = append(out, winTargetSpec{id: "ide", name: "IDE", path: hits[0]})
	}
	if hits := antigravityWinCLICandidates(roots); len(hits) > 0 {
		out = append(out, winTargetSpec{id: "cli", name: "CLI", path: hits[0], gate: cliPEMultiGate})
	}
	if hits := antigravityWinExtensionCandidates(); len(hits) > 0 {
		out = append(out, winTargetSpec{id: "extension", name: "Extension", path: hits[0], gate: extensionPEMultiGate})
	}
	return out
}

func antigravityPEVersion(targetPath string) string {
	// Walk up to 4 parent directories looking for package.json (supports both
	// <app>\resources\bin\language_server.exe and <app>\resources\app\out\main.js).
	dir := filepath.Dir(targetPath)
	candidates := []string{
		filepath.Join(dir, "package.json"),
	}
	cur := dir
	for i := 0; i < 4; i++ {
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
		candidates = append(candidates,
			filepath.Join(cur, "package.json"),
			filepath.Join(cur, "app", "package.json"),
			filepath.Join(cur, "resources", "app", "package.json"),
			filepath.Join(cur, "resources", "package.json"),
		)
	}
	for _, pkgPath := range candidates {
		data, err := os.ReadFile(pkgPath)
		if err != nil {
			continue
		}
		var pkg struct {
			Version string `json:"version"`
		}
		if err := json.Unmarshal(data, &pkg); err == nil && strings.TrimSpace(pkg.Version) != "" {
			return strings.TrimSpace(pkg.Version)
		}
	}
	return ""
}

func antigravityWinInspectTarget(spec winTargetSpec) antigravityTargetReport {
	tr := antigravityTargetReport{
		ID:      spec.id,
		Name:    spec.name,
		Path:    spec.path,
		Version: antigravityPEVersion(spec.path),
	}
	data, err := os.ReadFile(spec.path)
	if err != nil {
		tr.State = "error"
		tr.Detail = fmt.Sprintf("Не удалось прочитать %s: %v", filepath.Base(spec.path), err)
		return tr
	}
	if spec.gate == nil {
		state, stateErr := ideGateState(data)
		if stateErr != nil && state == "" {
			tr.State = "error"
			tr.Detail = stateErr.Error()
			return tr
		}
		tr.State = state
		if stateErr != nil {
			tr.Detail = stateErr.Error()
		}
		return tr
	}
	ranges, arch, err := peExecutableInfo(data)
	if err != nil {
		tr.State = "error"
		tr.Detail = err.Error()
		return tr
	}
	state, _, _, stateErr := spec.gate.resolve(data, ranges, arch)
	if stateErr != nil && state == "" {
		tr.State = "error"
		tr.Detail = stateErr.Error()
		return tr
	}
	tr.State = state
	if stateErr != nil {
		tr.Detail = stateErr.Error()
	}
	return tr
}

func antigravityBinaryBackupMatches(current, backup []byte) bool {
	if len(current) != len(backup) {
		return false
	}
	bakRanges, bakArch, err := peExecutableInfo(backup)
	if err != nil {
		return false
	}
	curRanges, curArch, err := peExecutableInfo(current)
	if err != nil || bakArch != curArch {
		return false
	}
	type replacement struct {
		offset int
		fix    []byte
	}
	var reps []replacement
	for _, mg := range []*peMultiGate{cliPEMultiGate, managerPEMultiGate} {
		bakState, bakOff, bakGate, err := mg.resolve(backup, bakRanges, bakArch)
		if bakState == "unsupported" {
			continue
		}
		if err != nil || bakState != "unpatched" {
			return false
		}
		curState, curOff, curGate, err := mg.resolve(current, curRanges, curArch)
		if err != nil || curOff != bakOff || curGate != bakGate {
			return false
		}
		if curState == "patched" {
			reps = append(reps, replacement{offset: bakOff, fix: bakGate.fix})
		}
	}
	if len(reps) == 0 {
		return false
	}
	expected := make([]byte, len(backup))
	copy(expected, backup)
	for _, r := range reps {
		copy(expected[r.offset:], r.fix)
	}
	return bytes.Equal(current, expected)
}

func antigravityBinaryHasAnyPatch(data []byte) bool {
	ranges, arch, err := peExecutableInfo(data)
	if err != nil {
		return false
	}
	for _, mg := range []*peMultiGate{cliPEMultiGate, managerPEMultiGate} {
		if st, _, _, err := mg.resolve(data, ranges, arch); err == nil && st == "patched" {
			return true
		}
	}
	return false
}

func antigravityEnsureBinaryBackup(binary, backup string, data []byte) error {
	if existing, err := os.ReadFile(backup); err == nil {
		if bytes.Equal(data, existing) {
			if !antigravityBinaryHasAnyPatch(existing) {
				return nil
			}
			return errors.New("резервная копия уже содержит патч — восстановите оригинал перед повторным патчингом")
		}
		if antigravityBinaryBackupMatches(data, existing) {
			return nil
		}
	}
	if antigravityBinaryHasAnyPatch(data) {
		return errors.New("не удалось подтвердить чистую резервную копию для уже пропатченного файла")
	}
	if err := antigravityWriteFile(backup, data); err != nil {
		return errors.New(antigravityPEWriteHint(binary, err))
	}
	return nil
}

func antigravityEnsureIDEBackup(path, backup string, data []byte) error {
	if existing, err := os.ReadFile(backup); err == nil {
		if bytes.Equal(data, existing) {
			if st, err := ideGateState(existing); err == nil && st == "unpatched" {
				return nil
			}
			return errors.New("резервная копия IDE не является чистой сборкой — патч отменён")
		}
	}
	if st, err := ideGateState(data); err != nil || st != "unpatched" {
		return errors.New("не удалось создать чистую резервную копию IDE")
	}
	if err := antigravityWriteFile(backup, data); err != nil {
		return errors.New(antigravityPEWriteHint(path, err))
	}
	return nil
}

func antigravityWinPatchOne(spec winTargetSpec) error {
	data, err := os.ReadFile(spec.path)
	if err != nil {
		return fmt.Errorf("не удалось прочитать %s: %w", filepath.Base(spec.path), err)
	}
	backup := spec.path + ".agybak"

	if spec.gate == nil {
		state, stateErr := ideGateState(data)
		if stateErr != nil {
			return stateErr
		}
		if state == "patched" {
			return nil
		}
		if err := antigravityEnsureIDEBackup(spec.path, backup, data); err != nil {
			return err
		}
		patched, err := ideApplyPatch(data)
		if err != nil {
			return err
		}
		if err := antigravityWriteFile(spec.path, patched); err != nil {
			return errors.New(antigravityPEWriteHint(spec.path, err))
		}
		check, err := os.ReadFile(spec.path)
		if err != nil {
			return fmt.Errorf("не удалось перечитать %s: %w", filepath.Base(spec.path), err)
		}
		if after, err := ideGateState(check); err != nil || after != "patched" {
			_ = antigravityWriteFile(spec.path, data)
			return errors.New("проверка IDE после записи не прошла, изменения отменены")
		}
		ideClearWinCaches()
		return nil
	}

	ranges, arch, err := peExecutableInfo(data)
	if err != nil {
		return err
	}
	state, offset, gate, stateErr := spec.gate.resolve(data, ranges, arch)
	if stateErr != nil {
		return stateErr
	}
	if state == "patched" {
		return nil
	}
	if err := antigravityEnsureBinaryBackup(spec.path, backup, data); err != nil {
		return err
	}
	patched := make([]byte, len(data))
	copy(patched, data)
	copy(patched[offset:], gate.fix)
	if err := antigravityWriteFile(spec.path, patched); err != nil {
		return errors.New(antigravityPEWriteHint(spec.path, err))
	}
	check, err := os.ReadFile(spec.path)
	if err != nil {
		return fmt.Errorf("не удалось перечитать %s: %w", filepath.Base(spec.path), err)
	}
	checkRanges, checkArch, err := peExecutableInfo(check)
	if err != nil {
		_ = antigravityWriteFile(spec.path, data)
		return errors.New("проверка после записи не прошла, изменения отменены")
	}
	if after, _, _, err := spec.gate.resolve(check, checkRanges, checkArch); err != nil || after != "patched" {
		_ = antigravityWriteFile(spec.path, data)
		return errors.New("проверка после записи не прошла, изменения отменены")
	}
	return nil
}

func antigravityWinRestoreOne(spec winTargetSpec) error {
	// Re-check current state first (a shared agy.exe may already have been restored
	// by an earlier target in the same run).
	current := antigravityWinInspectTarget(spec)
	if current.State != "patched" {
		return nil
	}
	backup := spec.path + ".agybak"
	original, err := os.ReadFile(backup)
	if err != nil {
		return errors.New("нет резервной копии для восстановления")
	}
	if spec.gate == nil {
		if backupState, err := ideGateState(original); err != nil || backupState != "unpatched" {
			return errors.New("резервная копия IDE не является чистой сборкой — восстановление отменено")
		}
		if err := antigravityWriteFile(spec.path, original); err != nil {
			return errors.New(antigravityPEWriteHint(spec.path, err))
		}
		check, err := os.ReadFile(spec.path)
		if err != nil {
			return fmt.Errorf("не удалось перечитать %s: %w", filepath.Base(spec.path), err)
		}
		if after, err := ideGateState(check); err != nil || after != "unpatched" {
			return errors.New("проверка после восстановления IDE не прошла")
		}
		ideClearWinCaches()
		return nil
	}

	ranges, arch, err := peExecutableInfo(original)
	if err != nil {
		return errors.New("резервная копия повреждена — восстановление отменено")
	}
	if backupState, _, _, err := spec.gate.resolve(original, ranges, arch); err != nil || backupState != "unpatched" {
		return errors.New("резервная копия не является чистой сборкой — восстановление отменено")
	}
	if err := antigravityWriteFile(spec.path, original); err != nil {
		return errors.New(antigravityPEWriteHint(spec.path, err))
	}
	check, err := os.ReadFile(spec.path)
	if err != nil {
		return fmt.Errorf("не удалось перечитать %s: %w", filepath.Base(spec.path), err)
	}
	checkRanges, checkArch, err := peExecutableInfo(check)
	if err != nil {
		return errors.New("проверка после восстановления не прошла")
	}
	if after, _, _, err := spec.gate.resolve(check, checkRanges, checkArch); err != nil || after != "unpatched" {
		return errors.New("проверка после восстановления не прошла")
	}
	return nil
}

func antigravityAggregateState(targets []antigravityTargetReport) string {
	if len(targets) == 0 {
		return "missing"
	}
	var hasPatched, hasUnpatched, hasError bool
	for _, t := range targets {
		switch t.State {
		case "patched":
			hasPatched = true
		case "unpatched":
			hasUnpatched = true
		case "error", "unknown":
			hasError = true
		}
	}
	switch {
	case hasPatched && hasUnpatched:
		return "partial"
	case hasUnpatched:
		return "unpatched"
	case hasPatched:
		return "patched"
	case hasError:
		return "error"
	default:
		return "unsupported"
	}
}

func antigravityPERun(action string) antigravityReport {
	report := antigravityReport{Rc: 1, Engine: "native"}
	specs := antigravityWinResolveTargets()
	if len(specs) == 0 {
		report.State = "missing"
		report.Rc = 0
		return report
	}

	inspectAll := func() []antigravityTargetReport {
		out := make([]antigravityTargetReport, 0, len(specs))
		for _, spec := range specs {
			out = append(out, antigravityWinInspectTarget(spec))
		}
		return out
	}

	targets := inspectAll()
	var actionErrs []string

	switch action {
	case "status":
		report.State = antigravityAggregateState(targets)
		if report.State != "error" {
			report.Rc = 0
		}
	case "patch":
		for i, spec := range specs {
			if targets[i].State != "unpatched" {
				continue
			}
			if err := antigravityWinPatchOne(spec); err != nil {
				actionErrs = append(actionErrs, fmt.Sprintf("%s: %s", spec.name, err.Error()))
			}
		}
		targets = inspectAll()
		report.State = antigravityAggregateState(targets)
		if len(actionErrs) == 0 && report.State != "error" {
			report.Rc = 0
		}
	case "restore":
		for i, spec := range specs {
			if targets[i].State != "patched" {
				continue
			}
			if err := antigravityWinRestoreOne(spec); err != nil {
				actionErrs = append(actionErrs, fmt.Sprintf("%s: %s", spec.name, err.Error()))
			}
		}
		targets = inspectAll()
		report.State = antigravityAggregateState(targets)
		if len(actionErrs) == 0 && report.State != "error" {
			report.Rc = 0
		}
	}

	report.Targets = targets
	for _, t := range targets {
		if report.Path == "" && t.Path != "" {
			report.Path = t.Path
		}
		if report.Version == "" && t.Version != "" {
			report.Version = t.Version
		}
	}
	if len(actionErrs) > 0 {
		report.Detail = strings.Join(actionErrs, "; ")
	} else {
		var details []string
		for _, t := range targets {
			if t.Detail != "" && (t.State == "error" || t.State == "unsupported") {
				if len(targets) == 1 {
					details = append(details, t.Detail)
				} else {
					details = append(details, fmt.Sprintf("%s: %s", t.Name, t.Detail))
				}
			}
		}
		report.Detail = strings.Join(details, "; ")
	}
	return report
}

type writeStageError struct {
	stage string // "temp" or "replace"
	err   error
}

func (e *writeStageError) Error() string { return e.err.Error() }
func (e *writeStageError) Unwrap() error { return e.err }

func antigravityWriteFile(path string, data []byte) error {
	temp, err := os.CreateTemp(filepath.Dir(path), ".agy-write-*")
	if err != nil {
		return &writeStageError{stage: "temp", err: err}
	}
	name := temp.Name()
	defer os.Remove(name)
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return &writeStageError{stage: "temp", err: err}
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return &writeStageError{stage: "temp", err: err}
	}
	if err := temp.Close(); err != nil {
		return &writeStageError{stage: "temp", err: err}
	}
	if err := os.Chmod(name, 0o755); err != nil {
		return &writeStageError{stage: "temp", err: err}
	}
	if err := os.Rename(name, path); err != nil {
		return &writeStageError{stage: "replace", err: err}
	}
	return nil
}

// antigravityPEWriteHint turns raw Windows file errors into an actionable instruction.
func antigravityPEWriteHint(targetPath string, err error) string {
	text := strings.ToLower(err.Error())
	var stageErr *writeStageError
	isReplace := errors.As(err, &stageErr) && stageErr.stage == "replace"
	switch {
	case strings.Contains(text, "being used by another process"), strings.Contains(text, "sharing violation"):
		return "Закройте Antigravity и повторите: файл занят запущенным приложением."
	case strings.Contains(text, "access is denied"), strings.Contains(text, "permission denied"):
		// On Windows, replacing a running .exe fails with Access Denied even when
		// the directory itself is writable (CreateTemp succeeded).
		if isReplace {
			return "Закройте Antigravity и повторите: файл занят запущенным приложением."
		}
		return "Нет прав на запись: запустите AI Exit Guard от имени администратора."
	}
	return fmt.Sprintf("Не удалось записать %s: %v", filepath.Base(targetPath), err)
}
