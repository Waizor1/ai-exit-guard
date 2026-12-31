package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// T3's Antigravity ACP client refreshes Google OAuth outside the system PAC.
// Keep explicit provider settings, including empty values and secret references.
func ensureAntigravityHTTPS(record map[string]any) bool {
	if record["driver"] != "antigravity" || record["enabled"] != true {
		return false
	}
	if raw, exists := record["config"]; exists {
		cfg, ok := raw.(map[string]any)
		if !ok || (cfg["binaryPath"] != nil && cfg["binaryPath"] != "") {
			return false
		}
	}
	env, ok := record["environment"].([]any)
	if _, exists := record["environment"]; exists && !ok {
		return false
	}
	hasBypass := false
	for _, item := range env {
		row, _ := item.(map[string]any)
		name, _ := row["name"].(string)
		switch strings.ToUpper(strings.TrimSpace(name)) {
		case "", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY":
			return false
		case "NO_PROXY":
			bypass, ok := row["value"].(string)
			if !ok || row["sensitive"] == true {
				return false
			}
			for _, host := range strings.Split(bypass, ",") {
				if strings.TrimSpace(host) == "*" {
					return false
				}
			}
			hasBypass = true
		}
	}
	// The relay only accepts HTTPS CONNECT. Leave plain HTTP alone.
	env = append(env, map[string]any{"name": "HTTPS_PROXY", "value": "http://" + localProxy, "sensitive": false})
	if !hasBypass {
		env = append(env, map[string]any{"name": "NO_PROXY", "value": "localhost,127.0.0.1,::1,github.com,.github.com,.githubusercontent.com,ghcr.io", "sensitive": false})
	}
	record["environment"] = env
	return true
}

func restoreT3Routes(path, bin string, antigravityReady bool) error {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return errors.New("файл настроек T3 недоступен")
	}
	old, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc map[string]any
	d := json.NewDecoder(bytes.NewReader(old))
	d.UseNumber()
	if err = d.Decode(&doc); err != nil {
		return err
	}
	if len(bytes.TrimSpace(old[d.InputOffset():])) != 0 {
		return errors.New("повреждён файл настроек T3")
	}
	providers, ok := doc["providerInstances"].(map[string]any)
	if !ok {
		return errors.New("формат настроек T3 не распознан")
	}
	if !updateT3Providers(providers, bin, antigravityReady) {
		return nil
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".guard-t3-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(append(data, '\n')); err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	current, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(current, old) {
		return errors.New("настройки T3 изменились, повторите действие")
	}
	return os.Rename(tmp.Name(), path)
}

func updateT3Providers(providers map[string]any, bin string, antigravityReady bool) bool {
	// A relay reconnect must never rerun legacy cleanup on other providers.
	if antigravityReady {
		record, _ := providers["antigravity"].(map[string]any)
		return ensureAntigravityHTTPS(record)
	}
	changed := false
	installed := "/Applications/AI Exit Guard.app/Contents/Resources"
	for id, client := range map[string]string{"codex": "codex", "claudeAgent": "claude", "antigravity": "antigravity"} {
		record, _ := providers[id].(map[string]any)
		if record == nil {
			continue
		}
		cfg, _ := record["config"].(map[string]any)
		current, _ := cfg["binaryPath"].(string)
		name := filepath.Base(current)
		owned := (filepath.Dir(current) == installed || filepath.Dir(current) == bin) && (name == "guarded-"+client || (id == "antigravity" && name == "agy"))
		if owned {
			delete(cfg, "binaryPath")
			changed = true
		}
		if id == "antigravity" {
			// Its explicit proxy is needed for OAuth even with domain routing.
			continue
		}
		list, ok := record["environment"].([]any)
		if !ok {
			continue
		}
		kept := make([]any, 0, len(list))
		for _, entry := range list {
			row, _ := entry.(map[string]any)
			key, _ := row["name"].(string)
			value, _ := row["value"].(string)
			switch strings.ToUpper(key) {
			case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY":
				if value == "http://127.0.0.1:39178" {
					changed = true
					continue
				}
			}
			kept = append(kept, entry)
		}
		if len(kept) != len(list) {
			record["environment"] = kept
		}
	}
	return changed
}
