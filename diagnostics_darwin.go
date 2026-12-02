//go:build darwin

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func runCmdOutput(ctx context.Context, timeout time.Duration, name string, args ...string) string {
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(c, name, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func collectPlatformDiagnostics(ctx context.Context) diagPlatformInfo {
	info := diagPlatformInfo{
		EnvProxy: diagProxyEnv{Process: collectEnvProxy()},
		HelpersPresent: map[string]bool{
			"rulesHelper":   fileExists("/Library/PrivilegedHelperTools/local.aiexitguard.rules"),
			"ingressHelper": fileExists("/Library/PrivilegedHelperTools/local.aiexitguard.ingress"),
		},
	}

	if ver := runCmdOutput(ctx, 2*time.Second, "/usr/bin/sw_vers"); ver != "" {
		info.OSVersion = strings.Join(strings.Fields(strings.ReplaceAll(ver, "\n", " · ")), " ")
	}

	if scProxy := runCmdOutput(ctx, 2*time.Second, "/usr/sbin/scutil", "--proxy"); scProxy != "" {
		parsed := map[string]string{}
		for _, line := range strings.Split(scProxy, "\n") {
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			switch k {
			case "HTTPEnable", "HTTPProxy", "HTTPPort", "HTTPSEnable", "HTTPSProxy", "HTTPSPort",
				"SOCKSEnable", "SOCKSProxy", "SOCKSPort", "ProxyAutoConfigEnable", "ProxyAutoConfigURLString":
				parsed[k] = sanitizeProxyValue(v)
			}
		}
		if len(parsed) > 0 {
			info.ScutilProxy = parsed
		}
	}

	if scDNS := runCmdOutput(ctx, 2*time.Second, "/usr/sbin/scutil", "--dns"); scDNS != "" {
		var summary []string
		for _, line := range strings.Split(scDNS, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "resolver #") ||
				strings.HasPrefix(trimmed, "domain   :") ||
				strings.HasPrefix(trimmed, "nameserver[") ||
				strings.HasPrefix(trimmed, "if_index :") {
				summary = append(summary, trimmed)
				if len(summary) >= 60 {
					break
				}
			}
		}
		info.ScutilDNS = summary
	}

	if listenRaw := runCmdOutput(ctx, 2*time.Second, "/usr/sbin/lsof", "-nP", "-iTCP:39178,443", "-sTCP:LISTEN", "-Fpcn"); listenRaw != "" {
		var curPID int
		var curCmd string
		for _, line := range strings.Split(listenRaw, "\n") {
			if len(line) < 2 {
				continue
			}
			switch line[0] {
			case 'p':
				curPID, _ = strconv.Atoi(line[1:])
			case 'c':
				curCmd = line[1:]
			case 'n':
				hostPort := line[1:]
				colon := strings.LastIndex(hostPort, ":")
				if colon > 0 {
					port, _ := strconv.Atoi(hostPort[colon+1:])
					info.Listeners = append(info.Listeners, diagListener{
						Address: hostPort[:colon],
						Port:    port,
						Process: curCmd,
						PID:     curPID,
					})
				}
			}
		}
	}

	if psRaw := runCmdOutput(ctx, 2*time.Second, "/bin/ps", "-axo", "comm="); psRaw != "" {
		counts := map[string]int{}
		kinds := map[string]string{}
		for _, line := range strings.Split(psRaw, "\n") {
			base := filepath.Base(strings.TrimSpace(line))
			kind := classifyProcessKind(base)
			if kind == "" {
				continue
			}
			key := strings.ToLower(base)
			counts[key]++
			kinds[key] = kind
		}
		for name, cnt := range counts {
			info.Processes = append(info.Processes, diagProcess{
				Name:  name,
				Count: cnt,
				Kind:  kinds[name],
			})
		}
		sort.Slice(info.Processes, func(i, j int) bool {
			if info.Processes[i].Kind != info.Processes[j].Kind {
				return info.Processes[i].Kind < info.Processes[j].Kind
			}
			return info.Processes[i].Name < info.Processes[j].Name
		})
	}

	if sockPath := os.Getenv("AI_GUARD_ACTIVITY_SOCKET"); sockPath != "" {
		flows := readFlows(sockPath)
		if flows != nil {
			domains := map[string]int{}
			for _, d := range flows {
				domains[d]++
			}
			info.ActivitySummary = map[string]any{
				"activePeers": len(flows),
				"domains":     domains,
			}
		}
	}

	return info
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
