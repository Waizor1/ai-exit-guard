package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestValidateAntigravityURL(t *testing.T) {
	allow := []string{
		"https://api.github.com/repos/QNIX-Dev/eligibility-antigravity-patcher/commits?path=manager.py&per_page=1",
		"https://raw.githubusercontent.com/QNIX-Dev/eligibility-antigravity-patcher/bad5331ba28435dd24b8d60cc032a27aa95504db/manager.py",
	}
	for _, u := range allow {
		if err := validateAntigravityURL(u); err != nil {
			t.Errorf("validateAntigravityURL(%q) unexpected error: %v", u, err)
		}
	}
	deny := []string{
		"http://api.github.com/repos/a/b/commits",
		"http://raw.githubusercontent.com/a/b/sha/manager.py",
		"https://evil.example/repos/a/b/commits",
		"https://api.github.com.evil.example/repos/a/b/commits",
		"https://user:pass@api.github.com/repos/a/b/commits",
		"https://api.github.com:8443/repos/a/b/commits",
		"file:///etc/passwd",
		"",
	}
	for _, u := range deny {
		if err := validateAntigravityURL(u); err == nil {
			t.Errorf("validateAntigravityURL(%q) = nil, want error", u)
		}
		if _, err := antigravityGet(context.Background(), u); err == nil {
			t.Errorf("antigravityGet(%q) = nil, want error", u)
		}
	}
}

func TestValidateAntigravityPinAndCommit(t *testing.T) {
	if err := validateAntigravityPin(antigravityPin{Repo: "QNIX-Dev/eligibility-antigravity-patcher", Path: "manager.py"}); err != nil {
		t.Fatalf("valid pin rejected: %v", err)
	}
	for _, bad := range []antigravityPin{
		{Repo: "../evil", Path: "manager.py"},
		{Repo: "owner/repo/extra", Path: "manager.py"},
		{Repo: "owner/repo", Path: "../manager.py"},
		{Repo: "owner/repo", Path: "/etc/passwd"},
		{Repo: "owner/repo?x=1", Path: "manager.py"},
	} {
		if err := validateAntigravityPin(bad); err == nil {
			t.Errorf("validateAntigravityPin(%+v) = nil, want error", bad)
		}
	}
	if !validGitCommitSHA("bad5331ba28435dd24b8d60cc032a27aa95504db") {
		t.Fatal("valid 40-char SHA rejected")
	}
	for _, bad := range []string{"", "main", "bad5331", strings.Repeat("z", 40)} {
		if validGitCommitSHA(bad) {
			t.Errorf("validGitCommitSHA(%q) = true, want false", bad)
		}
	}
}

func TestValidateAntigravityScriptAndInstallPermissions(t *testing.T) {
	realScript, err := os.ReadFile(filepath.Join("packaging", "antigravity", "antigravity_patcher.py"))
	if err != nil {
		t.Fatalf("read vendored patcher: %v", err)
	}
	if err := validateAntigravityScript(realScript); err != nil {
		t.Fatalf("vendored patcher failed validation: %v", err)
	}

	padding := strings.Repeat("# padding\n", 500)
	for name, bad := range map[string][]byte{
		"too small":         []byte("#!/usr/bin/env python3\nimport os\nTARGETS=()\nSPEC={}\ndef resolve(a,b): pass\n"),
		"html":              []byte("<!DOCTYPE html><html>python def resolve( SPEC = TARGETS import </html>" + padding),
		"nul byte":          append([]byte("#!/usr/bin/env python3\nimport os\nTARGETS=()\nSPEC = {}\ndef resolve(a,b): pass\n\x00"), padding...),
		"missing structure": []byte("#!/usr/bin/env python3\nimport os\nprint('hello')\n" + padding),
	} {
		if err := validateAntigravityScript(bad); err == nil {
			t.Errorf("validateAntigravityScript(%s) = nil, want error", name)
		}
	}

	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("XDG_CONFIG_HOME", tmpHome)
	t.Setenv("AppData", tmpHome)

	commit := antigravityCommit{SHA: "bad5331ba28435dd24b8d60cc032a27aa95504db"}
	state, err := antigravityInstallUpdate(commit, realScript)
	if err != nil {
		t.Fatalf("antigravityInstallUpdate failed: %v", err)
	}
	if state.Commit != commit.SHA || len(state.SHA256) != 64 {
		t.Fatalf("unexpected state: %+v", state)
	}
	dir, err := antigravityInstallDir()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		for _, name := range []string{"antigravity_patcher.py", "state.json"} {
			fi, err := os.Stat(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if perm := fi.Mode().Perm(); perm != 0o600 {
				t.Errorf("%s permissions = %04o, want 0600", name, perm)
			}
		}
	}

	// Valid downloaded engine must pass SHA-256 verification.
	if gotPath, gotState, ok := antigravityDownloadedEngine(); !ok || gotPath == "" || gotState.SHA256 != state.SHA256 {
		t.Fatalf("valid downloaded engine rejected: path=%q state=%+v ok=%v", gotPath, gotState, ok)
	}

	// Tampered script must fail closed so Guard falls back to bundled patcher.
	scriptPath := filepath.Join(dir, "antigravity_patcher.py")
	if err := os.WriteFile(scriptPath, append(append([]byte(nil), realScript...), []byte("\n# tampered\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := antigravityDownloadedEngine(); ok {
		t.Fatal("tampered downloaded engine was unexpectedly accepted")
	}

	// Restore valid script, then corrupt state.json SHA256 -> must fail closed.
	if err := os.WriteFile(scriptPath, realScript, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"commit":"bad5331ba28435dd24b8d60cc032a27aa95504db"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := antigravityDownloadedEngine(); ok {
		t.Fatal("downloaded engine without SHA256 was unexpectedly accepted")
	}
}
