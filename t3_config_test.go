package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const guardURL = "http://127.0.0.1:39178"

func TestT3PreservesAntigravityProxy(t *testing.T) {
	for _, url := range []string{guardURL, guardURL + "/"} {
		dir := t.TempDir()
		path := filepath.Join(dir, "settings.json")
		data := []byte(`{"providerInstances":{"antigravity":{"driver":"antigravity","enabled":true,"environment":[
			{"name":"HTTP_PROXY","value":"` + url + `"},{"name":"https_proxy","value":"` + url + `"},
			{"name":"NO_PROXY","value":"localhost,.internal"}
		]}}}`)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := restoreT3Routes(path, dir, false); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("startup migration rewrote Antigravity provider (%s): %v", url, err)
		}
	}
}

func TestT3AntigravityReady(t *testing.T) {
	for _, tc := range []struct {
		name, fields string
		repair       bool
	}{
		{"new", ``, true},
		{"empty", `,"environment":[]`, true},
		{"extra without bypass", `,"environment":[{"name":"EXTRA","value":"x"}]`, true},
		{"previous cleanup", `,"environment":[{"name":"no_proxy","value":"localhost,.corp","sensitive":false},{"name":"EXTRA","value":"x"}]`, true},
		{"custom binary", `,"config":{"binaryPath":"/custom/agy"}`, false},
		{"custom proxy", `,"environment":[{"name":"http_proxy","value":"http://office:8080"}]`, false},
		{"all proxy", `,"environment":[{"name":"ALL_PROXY","value":"socks5://office:8080"}]`, false},
		{"secret", `,"environment":[{"name":"Https_Proxy","sensitive":true}]`, false},
		{"opt out", `,"environment":[{"name":"HTTPS_PROXY","value":""}]`, false},
		{"bypass all", `,"environment":[{"name":"NO_PROXY","value":"localhost, *"}]`, false},
		{"bad list", `,"environment":{}`, false},
		{"bad entry", `,"environment":[null]`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "settings.json")
			data := []byte(`{"providerInstances":{"antigravity":{"enabled":true,"driver":"antigravity"` + tc.fields + `},"other":{"enabled":true}},"id":9007199254740993}`)
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			check := func(ready bool) []byte {
				t.Helper()
				if err := restoreT3Routes(path, dir, ready); err != nil {
					t.Fatal(err)
				}
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}
			if !bytes.Equal(check(false), data) {
				t.Fatal("injected before relay was ready")
			}
			got := check(true)
			if !bytes.Equal(check(true), got) || !bytes.Equal(check(false), got) {
				t.Fatal("not idempotent on reconnect or launch")
			}
			if !tc.repair {
				if !bytes.Equal(got, data) {
					t.Fatal("overrode explicit or invalid settings")
				}
				return
			}
			decode := func(raw []byte) map[string]any {
				t.Helper()
				var doc map[string]any
				d := json.NewDecoder(bytes.NewReader(raw))
				d.UseNumber()
				if err := d.Decode(&doc); err != nil {
					t.Fatal(err)
				}
				return doc
			}
			want := decode(data)
			provider := want["providerInstances"].(map[string]any)["antigravity"].(map[string]any)
			env, _ := provider["environment"].([]any)
			env = append(env, map[string]any{"name": "HTTPS_PROXY", "value": guardURL, "sensitive": false})
			hasBypass := false
			for _, entry := range env {
				if strings.EqualFold(entry.(map[string]any)["name"].(string), "NO_PROXY") {
					hasBypass = true
				}
			}
			if !hasBypass {
				env = append(env, map[string]any{"name": "NO_PROXY", "value": "localhost,127.0.0.1,::1,github.com,.github.com,.githubusercontent.com,ghcr.io", "sensitive": false})
			}
			provider["environment"] = env
			if !reflect.DeepEqual(decode(got), want) {
				t.Fatalf("unexpected settings: %s", got)
			}
		})
	}
}

func TestT3SkipsOtherProviders(t *testing.T) {
	for _, record := range []map[string]any{
		nil, {"driver": "antigravity", "enabled": false}, {"driver": "antigravity"}, {"driver": "other", "enabled": true},
	} {
		if ensureAntigravityHTTPS(record) {
			t.Fatal("modified missing, disabled or unknown provider")
		}
	}
}

func TestT3ReconnectLeavesOtherProxiesAlone(t *testing.T) {
	providers := map[string]any{"antigravity": map[string]any{"driver": "antigravity", "enabled": true}}
	for _, id := range []string{"codex", "claudeAgent"} {
		providers[id] = map[string]any{"environment": []any{map[string]any{"name": "HTTPS_PROXY", "value": guardURL}}}
	}
	before, err := json.Marshal(providers)
	if err != nil {
		t.Fatal(err)
	}
	if !updateT3Providers(providers, t.TempDir(), true) {
		t.Fatal("missing Antigravity repair")
	}
	delete(providers["antigravity"].(map[string]any), "environment")
	after, err := json.Marshal(providers)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("reconnect changed unrelated settings: %s (%v)", after, err)
	}
}

func TestT3RejectsTrailingData(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	data := []byte(`{"providerInstances":{"antigravity":{"driver":"antigravity","enabled":true}}} {}`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := restoreT3Routes(path, dir, true); err == nil {
		t.Fatal("accepted a second JSON object")
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(data, got) {
		t.Fatalf("damaged settings rewritten: %v", err)
	}
}
