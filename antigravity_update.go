package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

// The bundled patcher records the upstream commit it came from. The update
// button downloads manager.py from that repository at the newest commit that
// touched it, stores it outside the signed bundle and uses it first. A copy
// that fails to run never blocks patching: Guard falls back to the bundled one.
const antigravityAPI = "https://api.github.com"

type antigravityPin struct {
	Repo   string `json:"repo"`
	Path   string `json:"path"`
	Commit string `json:"commit"`
}

type antigravityEngineState struct {
	Commit      string `json:"commit"`
	InstalledAt string `json:"installedAt"`
	SHA256      string `json:"sha256,omitempty"`
}

type antigravityCommit struct {
	SHA    string `json:"sha"`
	Commit struct {
		Committer struct {
			Date string `json:"date"`
		} `json:"committer"`
	} `json:"commit"`
}

func antigravityAssetsDir() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(exe), "antigravity"), nil
}

func antigravityPinInfo() (antigravityPin, error) {
	var pin antigravityPin
	dir, err := antigravityAssetsDir()
	if err != nil {
		return pin, err
	}
	data, err := os.ReadFile(filepath.Join(dir, "VERSION"))
	if err != nil {
		return pin, err
	}
	if err := json.Unmarshal(data, &pin); err != nil {
		return pin, err
	}
	if err := validateAntigravityPin(pin); err != nil {
		return pin, err
	}
	return pin, nil
}

func validRepoSegment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func validateAntigravityPin(pin antigravityPin) error {
	owner, repo, ok := strings.Cut(pin.Repo, "/")
	if !ok || strings.Contains(repo, "/") || !validRepoSegment(owner) || !validRepoSegment(repo) {
		return errors.New("patcher pin repository is invalid")
	}
	if pin.Path == "" || strings.HasPrefix(pin.Path, "/") || strings.Contains(pin.Path, "\\") {
		return errors.New("patcher pin path is invalid")
	}
	for _, seg := range strings.Split(pin.Path, "/") {
		if !validRepoSegment(seg) {
			return errors.New("patcher pin path is invalid")
		}
	}
	return nil
}

func validGitCommitSHA(sha string) bool {
	if len(sha) != 40 && len(sha) != 64 {
		return false
	}
	for i := 0; i < len(sha); i++ {
		c := sha[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func validateAntigravityURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return errors.New("недопустимый URL обновления патчера")
	}
	if u.Scheme != "https" || u.User != nil {
		return errors.New("разрешены только HTTPS-запросы без учётных данных")
	}
	if u.Host != "api.github.com" && u.Host != "raw.githubusercontent.com" {
		return errors.New("недопустимый хост для загрузки патчера")
	}
	if u.Path == "" {
		return errors.New("пустой путь URL обновления патчера")
	}
	return nil
}

func validateAntigravityScript(data []byte) error {
	if len(data) < 4096 || len(data) > 4<<20 {
		return errors.New("скачанный файл патчера имеет недопустимый размер")
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return errors.New("скачанный файл патчера не является текстом UTF-8")
	}
	headLen := min(len(data), 1024)
	head := string(data[:headLen])
	headLower := strings.ToLower(head)
	if strings.Contains(headLower, "<!doctype") || strings.Contains(headLower, "<html") || strings.Contains(headLower, "<script") {
		return errors.New("скачанный файл не похож на скрипт патчера")
	}
	firstLine, _, _ := strings.Cut(head, "\n")
	hasShebang := strings.HasPrefix(firstLine, "#!") && strings.Contains(strings.ToLower(firstLine), "python")
	if !hasShebang && !strings.Contains(head, "import ") {
		return errors.New("скачанный файл не похож на Python-скрипт патчера")
	}
	body := string(data)
	hasSpec := strings.Contains(body, "SPEC =") || strings.Contains(body, "SPEC=")
	if !strings.Contains(body, "import ") || !strings.Contains(body, "def resolve(") || !strings.Contains(body, "TARGETS") || !hasSpec {
		return errors.New("скачанный файл не содержит ожидаемой структуры патчера")
	}
	return nil
}

// antigravityInstallDir holds the downloaded engine and its provenance.
func antigravityInstallDir() (string, error) {
	root, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(root, "AI Exit Guard", "antigravity")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

func antigravityDownloadedEngine() (string, antigravityEngineState, bool) {
	dir, err := antigravityInstallDir()
	if err != nil {
		return "", antigravityEngineState{}, false
	}
	script := filepath.Join(dir, "antigravity_patcher.py")
	if info, err := os.Lstat(script); err != nil || !info.Mode().IsRegular() {
		return "", antigravityEngineState{}, false
	}
	var state antigravityEngineState
	stateData, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil || json.Unmarshal(stateData, &state) != nil {
		return "", antigravityEngineState{}, false
	}
	if !isHexSHA256(state.SHA256) {
		return "", antigravityEngineState{}, false
	}
	data, err := os.ReadFile(script)
	if err != nil {
		return "", antigravityEngineState{}, false
	}
	sum := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), state.SHA256) {
		return "", antigravityEngineState{}, false
	}
	if validateAntigravityScript(data) != nil {
		return "", antigravityEngineState{}, false
	}
	return script, state, true
}

func antigravityGet(ctx context.Context, rawURL string) ([]byte, error) {
	if err := validateAntigravityURL(rawURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "AI-Exit-Guard")
	req.Header.Set("Accept", "application/vnd.github+json")
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("слишком много перенаправлений")
			}
			return validateAntigravityURL(req.URL.String())
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub ответил %s", resp.Status)
	}
	return body, nil
}

func antigravityLatestCommit(ctx context.Context, pin antigravityPin) (antigravityCommit, error) {
	if err := validateAntigravityPin(pin); err != nil {
		return antigravityCommit{}, err
	}
	rawURL := fmt.Sprintf("%s/repos/%s/commits?path=%s&per_page=1", antigravityAPI, pin.Repo, url.QueryEscape(pin.Path))
	data, err := antigravityGet(ctx, rawURL)
	if err != nil {
		return antigravityCommit{}, err
	}
	var commits []antigravityCommit
	if err := json.Unmarshal(data, &commits); err != nil {
		return antigravityCommit{}, err
	}
	if len(commits) == 0 {
		return antigravityCommit{}, errors.New("в репозитории нет коммитов для патчера")
	}
	if !validGitCommitSHA(commits[0].SHA) {
		return antigravityCommit{}, errors.New("некорректный хеш коммита патчера")
	}
	return commits[0], nil
}

func antigravityDownloadScript(ctx context.Context, pin antigravityPin, commit string) ([]byte, error) {
	if err := validateAntigravityPin(pin); err != nil {
		return nil, err
	}
	if !validGitCommitSHA(commit) {
		return nil, errors.New("некорректный хеш коммита патчера")
	}
	rawURL := fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", pin.Repo, commit, pin.Path)
	data, err := antigravityGet(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	if err := validateAntigravityScript(data); err != nil {
		return nil, err
	}
	return data, nil
}

// antigravityInstallUpdate replaces the downloaded engine atomically. The
// bundled copy stays untouched and remains the fallback.
func antigravityInstallUpdate(commit antigravityCommit, raw []byte) (antigravityEngineState, error) {
	if err := validateAntigravityScript(raw); err != nil {
		return antigravityEngineState{}, err
	}
	dir, err := antigravityInstallDir()
	if err != nil {
		return antigravityEngineState{}, err
	}
	script := filepath.Join(dir, "antigravity_patcher.py")
	temp, err := os.CreateTemp(dir, "antigravity_patcher-*.py")
	if err != nil {
		return antigravityEngineState{}, err
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return antigravityEngineState{}, err
	}
	if _, err := temp.Write(raw); err != nil {
		temp.Close()
		return antigravityEngineState{}, err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return antigravityEngineState{}, err
	}
	if err := temp.Close(); err != nil {
		return antigravityEngineState{}, err
	}
	if err := os.Rename(tempName, script); err != nil {
		return antigravityEngineState{}, err
	}
	sum := sha256.Sum256(raw)
	state := antigravityEngineState{
		Commit:      commit.SHA,
		InstalledAt: time.Now().Format("2006-01-02 15:04"),
		SHA256:      hex.EncodeToString(sum[:]),
	}
	payload, _ := json.MarshalIndent(state, "", "  ")
	if err := writeFileAtomic(filepath.Join(dir, "state.json"), payload); err != nil {
		os.Remove(script)
		return antigravityEngineState{}, err
	}
	return state, nil
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".state-*")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer os.Remove(name)
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func commandWithEnv(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	return cmd
}

// antigravityActiveCommit returns the upstream commit of the active engine.
func antigravityActiveCommit(pin antigravityPin) string {
	if _, state, ok := antigravityDownloadedEngine(); ok {
		return state.Commit
	}
	return pin.Commit
}
