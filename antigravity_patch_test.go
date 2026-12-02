package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestAntigravityReportFromLine(t *testing.T) {
	cases := []struct {
		name  string
		input string
		state string
		ok    bool
	}{
		{"single line", `{"state":"patched","rc":0}`, "patched", true},
		{"last json wins", "noise\n{\"state\":\"unpatched\",\"rc\":1}\n", "unpatched", true},
		{"trailing noise ignored", "{\"state\":\"patched\"}\nwarning", "patched", true},
		{"no json", "boom", "", false},
		{"empty", "", "", false},
		{"missing state", `{"rc":0}`, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			report, ok := antigravityReportFromLine([]byte(c.input))
			if ok != c.ok {
				t.Fatalf("ok = %v, want %v", ok, c.ok)
			}
			if report.State != c.state {
				t.Fatalf("state = %q, want %q", report.State, c.state)
			}
		})
	}
}

func TestAntigravityFailureHint(t *testing.T) {
	cases := []struct {
		name   string
		detail string
		want   bool
	}{
		{"app management", "cannot create a temporary replacement in /Applications/Antigravity.app/Contents: Operation not permitted: macOS blocked modification of an app bundle", true},
		{"library validation", "Electron Library Validation would reject bundled frameworks", true},
		{"locked", "Antigravity is running — close it and retry", true},
		{"plain failure", "post-write signature verification failed", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := antigravityFailureHint(c.detail) != ""; got != c.want {
				t.Fatalf("hint = %v, want %v", got, c.want)
			}
		})
	}
}

func TestAntigravityAppOverride(t *testing.T) {
	t.Setenv("AI_GUARD_ANTIGRAVITY_APP", "/tmp/Antigravity.app")
	candidates := antigravityAppCandidates()
	if len(candidates) == 0 || candidates[0] != "/tmp/Antigravity.app" {
		t.Fatalf("override not first: %v", candidates)
	}
}

func TestAntigravityBridgeMultiTargetIDE(t *testing.T) {
	python := antigravityPython()
	if python == "" {
		t.Skip("python3 not installed")
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	bridge := filepath.Join(wd, "packaging", "antigravity", "bridge.py")
	patcher := filepath.Join(wd, "packaging", "antigravity", "antigravity_patcher.py")

	dir := t.TempDir()
	ideJS := filepath.Join(dir, "main.js")
	origJS := []byte("function init(){return resetIsTierGCPTos(),this._svc.isGoogleInternal;}")
	if err := os.WriteFile(ideJS, origJS, 0o644); err != nil {
		t.Fatal(err)
	}
	// Unsupported binary target alongside IDE to verify partial/unsupported handling.
	extBin := filepath.Join(dir, "agy")
	if err := os.WriteFile(extBin, syntheticPEWithMachine(0xaa64, sampleManagerARM64Gate(), 0x40), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("AI_GUARD_ANTIGRAVITY_IDE", ideJS)
	t.Setenv("AI_GUARD_ANTIGRAVITY_EXTENSION", extBin)

	ctx := context.Background()
	st := antigravityInvoke(ctx, python, bridge, patcher, "status", "auto")
	if st.State != "unpatched" || st.Rc != 0 || len(st.Targets) != 2 {
		t.Fatalf("bridge status = %+v", st)
	}
	if st.Targets[0].ID != "ide" || st.Targets[0].State != "unpatched" {
		t.Fatalf("unexpected ide target: %+v", st.Targets[0])
	}
	if st.Targets[1].ID != "extension" || st.Targets[1].State != "unsupported" {
		t.Fatalf("unexpected extension target: %+v", st.Targets[1])
	}

	patched := antigravityInvoke(ctx, python, bridge, patcher, "patch", "auto")
	if patched.State != "patched" || patched.Rc != 0 {
		t.Fatalf("bridge patch = %+v", patched)
	}
	restored := antigravityInvoke(ctx, python, bridge, patcher, "restore", "auto")
	if restored.State != "unpatched" || restored.Rc != 0 {
		t.Fatalf("bridge restore = %+v", restored)
	}
	gotJS, err := os.ReadFile(ideJS)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotJS) != string(origJS) {
		t.Fatalf("main.js not restored cleanly: %s", string(gotJS))
	}
}
