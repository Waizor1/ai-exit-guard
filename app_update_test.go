package main

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCompareAppVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.14.14", "1.14.14", 0},
		{"v1.14.14", "1.14.14", 0},
		{"1.14.14-beta", "1.14.14", -1},
		{"1.14.14", "1.14.14-beta", 1},
		{"1.14.14-beta", "1.15.0-beta", -1},
		{"1.15.0", "1.14.14", 1},
		{"1.15.1", "1.15.0", 1},
		{"1.15.0.1", "1.15.0.2", -1},
		{"1.15.0.2", "1.15.0.1", 1},
		{"1.15.0.0", "1.15.0", 0},
		{"1.15.0-beta.2", "1.15.0-beta.10", -1},
		{"1.15.0-beta.10", "1.15.0-beta.2", 1},
		{"1.15.0-rc2", "1.15.0-rc10", -1},
		{"1.15.0-beta", "1.15.0-beta.1", -1},
	}
	for _, c := range cases {
		if got := compareAppVersions(c.a, c.b); got != c.want {
			t.Errorf("compareAppVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
	if _, ok := parseAppVersion("1.2.3.bad"); ok {
		t.Fatal("invalid 4th version component accepted")
	}
}

func TestSelectReleaseAsset(t *testing.T) {
	assets := []githubAsset{
		{Name: "AI-Exit-Guard-1.15.0.dmg", BrowserDownloadURL: "https://example.test/mac.dmg"},
		{Name: "AI-Exit-Guard-Windows-x64.zip", BrowserDownloadURL: "https://example.test/win.zip"},
		{Name: "SHA256SUMS.txt", BrowserDownloadURL: "https://example.test/SHA256SUMS.txt"},
	}
	mac, sums, ok := selectReleaseAsset(assets, "darwin")
	if !ok || mac.Name != "AI-Exit-Guard-1.15.0.dmg" || sums == "" {
		t.Fatalf("darwin selection failed: %+v sums=%q ok=%v", mac, sums, ok)
	}
	win, sums, ok := selectReleaseAsset(assets, "windows")
	if !ok || win.Name != "AI-Exit-Guard-Windows-x64.zip" || sums == "" {
		t.Fatalf("windows selection failed: %+v sums=%q ok=%v", win, sums, ok)
	}
}

func TestParseSHA256Sums(t *testing.T) {
	body := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  AI-Exit-Guard-1.15.0.dmg\r\n" +
		"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb *AI-Exit-Guard-Windows-x64.zip\n" +
		"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC  AI Exit Guard 1.15.0.dmg\n" +
		"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd *AI Exit Guard App Update.zip\n" +
		"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz  bad-hex.dmg\n"
	if got := parseSHA256Sums(body, "AI-Exit-Guard-Windows-x64.zip"); got != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("got %q", got)
	}
	if got := parseSHA256Sums(body, "AI Exit Guard 1.15.0.dmg"); got != "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" {
		t.Fatalf("filename with spaces failed: got %q", got)
	}
	if got := parseSHA256Sums(body, "AI Exit Guard App Update.zip"); got != "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" {
		t.Fatalf("binary-mode filename with spaces failed: got %q", got)
	}
	if got := parseSHA256Sums(body, "bad-hex.dmg"); got != "" {
		t.Fatalf("non-hex hash accepted: %q", got)
	}
}

func TestAppUpdateVerifySumsFailClosed(t *testing.T) {
	const validHash = "1111111111111111111111111111111111111111111111111111111111111111"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte(validHash + "  AI Exit Guard.dmg\n"))
		case "/missing":
			_, _ = w.Write([]byte(validHash + "  Other File.dmg\n"))
		case "/status500":
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	if err := appUpdateVerifySums(ctx, srv.URL+"/ok", "AI Exit Guard.dmg", validHash); err != nil {
		t.Fatalf("expected valid hash to pass: %v", err)
	}
	if err := appUpdateVerifySums(ctx, srv.URL+"/ok", "AI Exit Guard.dmg", "2222222222222222222222222222222222222222222222222222222222222222"); err == nil {
		t.Fatal("expected mismatched hash to fail")
	}
	if err := appUpdateVerifySums(ctx, srv.URL+"/missing", "AI Exit Guard.dmg", validHash); err == nil {
		t.Fatal("expected missing filename in SHA256SUMS.txt to fail closed")
	}
	if err := appUpdateVerifySums(ctx, srv.URL+"/status500", "AI Exit Guard.dmg", validHash); err == nil {
		t.Fatal("expected non-200 SHA256SUMS.txt response to fail closed")
	}
	if err := appUpdateVerifySums(ctx, "http://127.0.0.1:1/unreachable", "AI Exit Guard.dmg", validHash); err == nil {
		t.Fatal("expected unreachable SHA256SUMS.txt to fail closed")
	}
	if err := appUpdateVerifySums(ctx, "", "AI Exit Guard.dmg", validHash); err == nil {
		t.Fatal("expected empty sumsURL to fail closed")
	}
}

func TestSelectBestReleaseSkipsPrereleaseAndDraft(t *testing.T) {
	releases := []githubRelease{
		{
			TagName:    "v2.0.0-rc1",
			Prerelease: true,
			Assets:     []githubAsset{{Name: "AI Exit Guard.dmg", BrowserDownloadURL: "https://example.test/rc.dmg"}},
		},
		{
			TagName: "v2.0.0",
			Draft:   true,
			Assets:  []githubAsset{{Name: "AI Exit Guard.dmg", BrowserDownloadURL: "https://example.test/draft.dmg"}},
		},
		{
			TagName: "v1.15.0",
			Assets:  []githubAsset{{Name: "AI Exit Guard.dmg", BrowserDownloadURL: "https://example.test/stable.dmg"}},
		},
	}
	best, asset, _ := selectBestRelease(releases, "darwin")
	if best == nil || best.TagName != "v1.15.0" || asset.BrowserDownloadURL != "https://example.test/stable.dmg" {
		t.Fatalf("unexpected best release: %+v %+v", best, asset)
	}
	betaOnly := []githubRelease{
		{TagName: "v1.18.0-beta", Prerelease: true, Assets: []githubAsset{{Name: "AI-Exit-Guard-1.18.0-beta.dmg", BrowserDownloadURL: "https://example.test/1.18.dmg"}}},
		{TagName: "v1.19.0-beta", Prerelease: true, Assets: []githubAsset{{Name: "AI-Exit-Guard-1.19.0-beta.dmg", BrowserDownloadURL: "https://example.test/1.19.dmg"}}},
	}
	bestBeta, betaAsset, _ := selectBestRelease(betaOnly, "darwin")
	if bestBeta == nil || bestBeta.TagName != "v1.19.0-beta" || betaAsset.BrowserDownloadURL != "https://example.test/1.19.dmg" {
		t.Fatalf("expected prerelease fallback when only beta releases exist: %+v %+v", bestBeta, betaAsset)
	}
}

func TestExtractZipSafeCapsTotalSize(t *testing.T) {
	tmp := t.TempDir()
	zipPath := filepath.Join(tmp, "bomb.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, name := range []string{"a.bin", "b.bin", "c.bin"} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(bytes.Repeat([]byte("A"), 4096)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	if err := extractZipSafeWithLimit(zipPath, filepath.Join(tmp, "out-fail"), 8192, 10000); err == nil {
		t.Fatal("expected total uncompressed limit to reject archive")
	}
	if err := extractZipSafeWithLimit(zipPath, filepath.Join(tmp, "out-ok"), 8192, 16384); err != nil {
		t.Fatalf("expected archive within limit to extract: %v", err)
	}

	// Verify dangerous zip file modes (setuid/world-writable or 0000) are masked cleanly.
	modeZip := filepath.Join(tmp, "modes.zip")
	mf, err := os.Create(modeZip)
	if err != nil {
		t.Fatal(err)
	}
	mzw := zip.NewWriter(mf)
	for name, mode := range map[string]os.FileMode{
		"suid.bin": os.ModeSetuid | 0o777,
		"zero.txt": 0o000,
	} {
		hdr := &zip.FileHeader{Name: name}
		hdr.SetMode(mode)
		w, err := mzw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte("ok"))
	}
	if err := mzw.Close(); err != nil {
		t.Fatal(err)
	}
	mf.Close()
	modeOut := filepath.Join(tmp, "out-modes")
	if err := extractZipSafeWithLimit(modeZip, modeOut, 8192, 16384); err != nil {
		t.Fatalf("mode zip extract failed: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(modeOut, "suid.bin")); err != nil {
		t.Fatal(err)
	} else if fi.Mode()&os.ModeSetuid != 0 || (runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0) || fi.Mode().Perm()&0o600 != 0o600 {
		t.Fatalf("suid.bin unsafe mode: %v", fi.Mode())
	}
	if fi, err := os.Stat(filepath.Join(modeOut, "zero.txt")); err != nil {
		t.Fatal(err)
	} else if fi.Mode().Perm()&0o600 != 0o600 {
		t.Fatalf("zero.txt unreadable mode: %v", fi.Mode())
	}
}

func TestBuildWindowsUpdateScript(t *testing.T) {
	script, err := buildWindowsUpdateScript(`C:\Temp\100% safe\files`, `C:\Program Files\AI Exit Guard`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"setlocal DisableDelayedExpansion",
		`set "SRC=C:\Temp\100%% safe\files"`,
		`set "DST=C:\Program Files\AI Exit Guard"`,
		"for /L %%I in (1,1,15)",
		"AI Exit Guard.exe",
		"guard-core.exe",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q:\n%s", want, script)
		}
	}
	if _, err := buildWindowsUpdateScript("C:\\bad\r\npath", `C:\dst`); err == nil {
		t.Fatal("expected newline in path to be rejected")
	}
}
