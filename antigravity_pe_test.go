package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// syntheticPE builds a minimal PE image with one executable section that holds
// the manager gate at sectionOffset.
func syntheticPE(gate []byte, sectionOffset int) []byte {
	const lfanew = 0x80
	const rawPtr = 0x400
	const rawSize = 0x400
	data := make([]byte, rawPtr+rawSize)
	copy(data, "MZ")
	binary.LittleEndian.PutUint32(data[0x3c:], lfanew)
	copy(data[lfanew:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(data[lfanew+6:], 1)     // sections
	binary.LittleEndian.PutUint16(data[lfanew+20:], 0xE0) // optional header size
	header := lfanew + 24 + 0xE0
	copy(data[header:], ".text")
	binary.LittleEndian.PutUint32(data[header+16:], rawSize)
	binary.LittleEndian.PutUint32(data[header+20:], rawPtr)
	binary.LittleEndian.PutUint32(data[header+36:], 0x20000000|0x40000000)
	copy(data[rawPtr+sectionOffset:], gate)
	return data
}

func TestPEGateState(t *testing.T) {
	plain, _ := parseGatePattern("80 78 08 00 74 2a 48 8b 54 24 70 48 89 50 60")
	patched, _ := parseGatePattern("c6 40 08 01 90 90 48 8b 54 24 70 48 89 50 60")

	state, offset, err := peGateState(syntheticPE(plain, 0x40))
	if err != nil || state != "unpatched" || offset != 0x440 {
		t.Fatalf("plain: state=%q offset=%#x err=%v", state, offset, err)
	}
	state, _, err = peGateState(syntheticPE(patched, 0x40))
	if err != nil || state != "patched" {
		t.Fatalf("patched: state=%q err=%v", state, err)
	}
	state, _, err = peGateState(syntheticPE([]byte("nothing here"), 0x40))
	if state != "unsupported" || err == nil {
		t.Fatalf("missing gate: state=%q err=%v", state, err)
	}
}

func TestPEPatchRestore(t *testing.T) {
	plain, _ := parseGatePattern("80 78 08 00 74 2a 48 8b 54 24 70 48 89 50 60")
	dir := t.TempDir()
	exe := filepath.Join(dir, "language_server.exe")
	if err := os.WriteFile(exe, syntheticPE(plain, 0x40), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AI_GUARD_ANTIGRAVITY_APP", exe)

	if report := antigravityPERun("status"); report.State != "unpatched" {
		t.Fatalf("initial status = %q", report.State)
	}
	if report := antigravityPERun("patch"); report.State != "patched" || report.Rc != 0 {
		t.Fatalf("patch = %q rc=%d %s", report.State, report.Rc, report.Detail)
	}
	if _, err := os.Stat(exe + ".agybak"); err != nil {
		t.Fatalf("backup missing: %v", err)
	}
	if report := antigravityPERun("status"); report.State != "patched" {
		t.Fatalf("status after patch = %q", report.State)
	}
	if report := antigravityPERun("restore"); report.State != "unpatched" || report.Rc != 0 {
		t.Fatalf("restore = %q rc=%d %s", report.State, report.Rc, report.Detail)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if state, _, _ := peGateState(data); state != "unpatched" {
		t.Fatalf("file after restore = %q", state)
	}
}

// TestPEGateRealBinary checks the shipped signature against a real Windows
// build. Set AI_GUARD_PE_FIXTURE to language_server.exe to run it.
func TestPEGateRealBinary(t *testing.T) {
	fixture := os.Getenv("AI_GUARD_PE_FIXTURE")
	if fixture == "" {
		t.Skip("AI_GUARD_PE_FIXTURE not set")
	}
	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	state, offset, err := peGateState(data)
	if err != nil {
		t.Fatalf("gate: %v", err)
	}
	t.Logf("state=%s offset=%#x", state, offset)
	if state != "unpatched" && state != "patched" {
		t.Fatalf("unexpected state %q", state)
	}
}

// TestPERealBinaryPatch runs patch and restore against a copy of a real build.
func TestPERealBinaryPatch(t *testing.T) {
	fixture := os.Getenv("AI_GUARD_PE_FIXTURE")
	if fixture == "" {
		t.Skip("AI_GUARD_PE_FIXTURE not set")
	}
	original, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(t.TempDir(), "language_server.exe")
	if err := os.WriteFile(exe, original, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AI_GUARD_ANTIGRAVITY_APP", exe)
	if report := antigravityPERun("patch"); report.State != "patched" || report.Rc != 0 {
		t.Fatalf("patch = %q rc=%d %s", report.State, report.Rc, report.Detail)
	}
	if report := antigravityPERun("restore"); report.State != "unpatched" || report.Rc != 0 {
		t.Fatalf("restore = %q rc=%d %s", report.State, report.Rc, report.Detail)
	}
	restored, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != string(original) {
		t.Fatal("restored file differs from the original build")
	}
}

func syntheticPEWithMachine(machine uint16, payload []byte, sectionOffset int) []byte {
	const lfanew = 0x80
	const rawPtr = 0x400
	rawSize := 0x400
	if sectionOffset+len(payload)+0x40 > rawSize {
		rawSize = sectionOffset + len(payload) + 0x100
	}
	data := make([]byte, rawPtr+rawSize)
	copy(data, "MZ")
	binary.LittleEndian.PutUint32(data[0x3c:], lfanew)
	copy(data[lfanew:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(data[lfanew+4:], machine)
	binary.LittleEndian.PutUint16(data[lfanew+6:], 1)
	binary.LittleEndian.PutUint16(data[lfanew+20:], 0xE0)
	header := lfanew + 24 + 0xE0
	copy(data[header:], ".text")
	binary.LittleEndian.PutUint32(data[header+16:], uint32(rawSize))
	binary.LittleEndian.PutUint32(data[header+20:], rawPtr)
	binary.LittleEndian.PutUint32(data[header+36:], 0x20000000|0x40000000)
	copy(data[rawPtr+sectionOffset:], payload)
	return data
}

func sampleCLIX64Gate() []byte {
	return mustParseHexBytes(
		"48 85 c9 0f 84 11 22 33 44 " +
			"80 79 08 00 0f 85 55 66 77 88 " +
			"48 89 c8 90 e8 99 aa bb cc " +
			"48 89 84 24 e0 00 00 00 " +
			"48 89 9c 24 e8 00 00 00 " +
			"48 89 8c 24 f0 00 00 00")
}

func sampleCLIARM64WithContext() []byte {
	// cbnz x1, +0x10 (0xb5000081) ; cbz x0, +0x10 (0xb4000080)
	// followed by ldrb w2,[x0,#8] ; tbnz w2,#0,+0x20 ; bl ; stp x0-x7
	return mustParseHexBytes(
		"81 00 00 b5 80 00 00 b4 " +
			"02 20 40 39 22 01 01 37 " +
			"10 00 00 94 " +
			"e0 87 0e a9 e2 8f 0f a9 e4 97 10 a9 e6 9f 11 a9")
}

func sampleManagerX64Gate() []byte {
	return mustParseHexBytes("80 78 08 00 74 2a 48 8b 54 24 70 48 89 50 60")
}

func sampleManagerARM64Gate() []byte {
	return mustParseHexBytes("03 20 40 39 23 01 01 36 e3 13 48 a9 03 10 06 a9")
}

func TestPEAllTargetsPatchRestore(t *testing.T) {
	dir := t.TempDir()

	// Manager (x64)
	mgrDir := filepath.Join(dir, "Antigravity", "resources", "bin")
	if err := os.MkdirAll(mgrDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mgrExe := filepath.Join(mgrDir, "language_server.exe")
	mgrOrig := syntheticPEWithMachine(0x8664, sampleManagerX64Gate(), 0x40)
	if err := os.WriteFile(mgrExe, mgrOrig, 0o755); err != nil {
		t.Fatal(err)
	}
	// Minified single-line package.json to verify JSON version parsing.
	if err := os.WriteFile(filepath.Join(dir, "Antigravity", "resources", "package.json"), []byte(`{"name":"antigravity","version":"2.35.1"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// IDE (main.js + cache dirs)
	ideDir := filepath.Join(dir, "Antigravity IDE", "resources", "app", "out")
	if err := os.MkdirAll(ideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ideJS := filepath.Join(ideDir, "main.js")
	ideOrig := []byte("function check(){return this.resetIsTierGCPTos(),this._authSvc.isGoogleInternal&&ok()}")
	if err := os.WriteFile(ideJS, ideOrig, 0o644); err != nil {
		t.Fatal(err)
	}
	appdata := filepath.Join(dir, "appdata")
	cacheDir := filepath.Join(appdata, "Antigravity IDE", "CachedData")
	codeCacheDir := filepath.Join(appdata, "Antigravity IDE", "Code Cache", "js")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(codeCacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "v8.cache"), []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPDATA", appdata)
	t.Setenv("USERPROFILE", filepath.Join(dir, "profile"))

	// CLI (x64)
	cliExe := filepath.Join(dir, "agy.exe")
	cliOrig := syntheticPEWithMachine(0x8664, sampleCLIX64Gate(), 0x80)
	if err := os.WriteFile(cliExe, cliOrig, 0o755); err != nil {
		t.Fatal(err)
	}

	// Extension (x64)
	extExe := filepath.Join(dir, "ext-agy.exe")
	extOrig := syntheticPEWithMachine(0x8664, sampleManagerX64Gate(), 0x50)
	if err := os.WriteFile(extExe, extOrig, 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("AI_GUARD_ANTIGRAVITY_MANAGER", mgrExe)
	t.Setenv("AI_GUARD_ANTIGRAVITY_IDE", ideJS)
	t.Setenv("AI_GUARD_ANTIGRAVITY_CLI", cliExe)
	t.Setenv("AI_GUARD_ANTIGRAVITY_EXTENSION", extExe)

	st := antigravityPERun("status")
	if st.State != "unpatched" || st.Rc != 0 || len(st.Targets) != 4 || st.Version != "2.35.1" {
		t.Fatalf("initial status = %+v", st)
	}

	patched := antigravityPERun("patch")
	if patched.State != "patched" || patched.Rc != 0 {
		t.Fatalf("patch = %+v", patched)
	}
	for _, tr := range patched.Targets {
		if tr.State != "patched" {
			t.Fatalf("target %s not patched: %+v", tr.ID, tr)
		}
	}
	if _, err := os.Stat(cacheDir); !os.IsNotExist(err) {
		t.Fatalf("expected IDE CachedData to be cleared, stat err=%v", err)
	}
	if _, err := os.Stat(codeCacheDir); !os.IsNotExist(err) {
		t.Fatalf("expected IDE Code Cache/js to be cleared, stat err=%v", err)
	}

	gotJS, err := os.ReadFile(ideJS)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(gotJS, []byte("resetIsTierGCPTos(),true&&ok()")) {
		t.Fatalf("unexpected patched main.js: %s", string(gotJS))
	}

	// Recreate cache dir to verify restore also clears it.
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	restored := antigravityPERun("restore")
	if restored.State != "unpatched" || restored.Rc != 0 {
		t.Fatalf("restore = %+v", restored)
	}
	if _, err := os.Stat(cacheDir); !os.IsNotExist(err) {
		t.Fatalf("expected IDE CachedData cleared after restore, err=%v", err)
	}
	for name, tc := range map[string]struct {
		path string
		want []byte
	}{
		"manager":   {mgrExe, mgrOrig},
		"ide":       {ideJS, ideOrig},
		"cli":       {cliExe, cliOrig},
		"extension": {extExe, extOrig},
	} {
		got, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, tc.want) {
			t.Fatalf("%s restored bytes differ from original", name)
		}
	}
}

func TestPEARM64GatesAndCLIContext(t *testing.T) {
	// Manager arm64
	mgr := syntheticPEWithMachine(0xaa64, sampleManagerARM64Gate(), 0x40)
	st, _, err := peGateState(mgr)
	if err != nil || st != "unpatched" {
		t.Fatalf("manager arm64: state=%q err=%v", st, err)
	}

	// CLI arm64 with required context
	cliValid := syntheticPEWithMachine(0xaa64, sampleCLIARM64WithContext(), 0x40)
	ranges, arch, err := peExecutableInfo(cliValid)
	if err != nil || arch != "arm64" {
		t.Fatalf("peExecutableInfo: arch=%q err=%v", arch, err)
	}
	st, off, gate, err := cliPEMultiGate.resolve(cliValid, ranges, arch)
	if err != nil || st != "unpatched" || gate != cliPEGateARM64 || off != 0x448 {
		t.Fatalf("cli arm64 valid: state=%q off=%#x err=%v", st, off, err)
	}

	// CLI arm64 without cbnz/cbz prefix must NOT match
	noCtx := sampleCLIARM64WithContext()[8:]
	cliInvalid := syntheticPEWithMachine(0xaa64, noCtx, 0x40)
	ranges2, arch2, _ := peExecutableInfo(cliInvalid)
	if st2, _, _, _ := cliPEMultiGate.resolve(cliInvalid, ranges2, arch2); st2 != "unsupported" {
		t.Fatalf("cli arm64 without context unexpectedly matched: %q", st2)
	}
}

func TestPEPartialStateAndTopUpPatch(t *testing.T) {
	dir := t.TempDir()
	mgrExe := filepath.Join(dir, "language_server.exe")
	patchedMgr := syntheticPEWithMachine(0x8664, mustParseHexBytes("c6 40 08 01 90 90 48 8b 54 24 70 48 89 50 60"), 0x40)
	if err := os.WriteFile(mgrExe, patchedMgr, 0o755); err != nil {
		t.Fatal(err)
	}
	ideJS := filepath.Join(dir, "main.js")
	if err := os.WriteFile(ideJS, []byte("x=resetIsTierGCPTos(),this.foo.isGoogleInternal;"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AI_GUARD_ANTIGRAVITY_MANAGER", mgrExe)
	t.Setenv("AI_GUARD_ANTIGRAVITY_IDE", ideJS)

	st := antigravityPERun("status")
	if st.State != "partial" || st.Rc != 0 {
		t.Fatalf("expected partial status, got %+v", st)
	}
	res := antigravityPERun("patch")
	if res.State != "patched" || res.Rc != 0 {
		t.Fatalf("top-up patch failed: %+v", res)
	}
}

func TestPESharedAgyCLIAndExtension(t *testing.T) {
	dir := t.TempDir()
	// Single agy.exe containing both CLI gate and hub (extension) gate.
	payload := make([]byte, 0x180)
	copy(payload[0x20:], sampleCLIX64Gate())
	copy(payload[0x100:], sampleManagerX64Gate())
	sharedExe := filepath.Join(dir, "agy.exe")
	orig := syntheticPEWithMachine(0x8664, payload, 0x40)
	if err := os.WriteFile(sharedExe, orig, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AI_GUARD_ANTIGRAVITY_CLI", sharedExe)
	t.Setenv("AI_GUARD_ANTIGRAVITY_EXTENSION", sharedExe)

	res := antigravityPERun("patch")
	if res.State != "patched" || res.Rc != 0 {
		t.Fatalf("shared patch failed: %+v", res)
	}
	for _, tr := range res.Targets {
		if tr.State != "patched" {
			t.Fatalf("shared target %s not patched: %+v", tr.ID, tr)
		}
	}
	bak, err := os.ReadFile(sharedExe + ".agybak")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bak, orig) {
		t.Fatal("shared backup was overwritten instead of keeping pristine original")
	}

	restored := antigravityPERun("restore")
	if restored.State != "unpatched" || restored.Rc != 0 {
		t.Fatalf("shared restore failed: %+v", restored)
	}
	after, err := os.ReadFile(sharedExe)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, orig) {
		t.Fatal("shared agy.exe not restored identically")
	}
}

func TestPEStaleBackupRefreshedAfterAppUpdate(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "language_server.exe")
	v1 := syntheticPEWithMachine(0x8664, sampleManagerX64Gate(), 0x40)
	if err := os.WriteFile(exe, v1, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AI_GUARD_ANTIGRAVITY_APP", exe)

	if res := antigravityPERun("patch"); res.State != "patched" || res.Rc != 0 {
		t.Fatalf("v1 patch failed: %+v", res)
	}
	// Simulate app auto-update overwriting language_server.exe with a newer build (v2).
	v2 := syntheticPEWithMachine(0x8664, sampleManagerX64Gate(), 0x80)
	if err := os.WriteFile(exe, v2, 0o755); err != nil {
		t.Fatal(err)
	}
	if res := antigravityPERun("patch"); res.State != "patched" || res.Rc != 0 {
		t.Fatalf("v2 patch failed: %+v", res)
	}
	if res := antigravityPERun("restore"); res.State != "unpatched" || res.Rc != 0 {
		t.Fatalf("v2 restore failed: %+v", res)
	}
	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, v2) {
		t.Fatal("restore rolled back to stale v1 backup instead of refreshed v2 backup")
	}
}

func TestPEUnsupportedTargetDoesNotBlockSupported(t *testing.T) {
	dir := t.TempDir()
	mgrExe := filepath.Join(dir, "language_server.exe")
	if err := os.WriteFile(mgrExe, syntheticPEWithMachine(0x8664, sampleManagerX64Gate(), 0x40), 0o755); err != nil {
		t.Fatal(err)
	}
	// ARM64 extension is intentionally unsupported by extensionPEMultiGate.
	extExe := filepath.Join(dir, "agy.exe")
	if err := os.WriteFile(extExe, syntheticPEWithMachine(0xaa64, sampleManagerARM64Gate(), 0x40), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AI_GUARD_ANTIGRAVITY_MANAGER", mgrExe)
	t.Setenv("AI_GUARD_ANTIGRAVITY_EXTENSION", extExe)

	res := antigravityPERun("patch")
	if res.State != "patched" || res.Rc != 0 {
		t.Fatalf("expected patched/rc=0 despite unsupported extension, got %+v", res)
	}
}

func TestPEWinDedupNewest(t *testing.T) {
	dir := t.TempDir()
	oldFile := filepath.Join(dir, "a_old.exe")
	newFile := filepath.Join(dir, "z_new.exe")
	if err := os.WriteFile(oldFile, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newFile, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-2 * time.Hour)
	newTime := time.Now().Add(-1 * time.Minute)
	_ = os.Chtimes(oldFile, oldTime, oldTime)
	_ = os.Chtimes(newFile, newTime, newTime)

	got := antigravityWinDedupNewest([]string{oldFile, newFile, oldFile})
	if len(got) != 2 || got[0] != newFile {
		t.Fatalf("expected newest file first, got %v", got)
	}
}
