//go:build windows

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

func windowsSystemRoot() string {
	if sysRoot := os.Getenv("SystemRoot"); sysRoot != "" {
		return sysRoot
	}
	return `C:\Windows`
}

func runPowerShellJSON(ctx context.Context, script string, timeout time.Duration, into any) error {
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ps := filepath.Join(windowsSystemRoot(), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	full := "$ErrorActionPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); " + script
	u16 := utf16.Encode([]rune(full))
	raw := make([]byte, len(u16)*2)
	for i, v := range u16 {
		raw[i*2] = byte(v)
		raw[i*2+1] = byte(v >> 8)
	}
	encoded := base64.StdEncoding.EncodeToString(raw)
	out, err := exec.CommandContext(c, ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded).Output()
	if err != nil {
		return err
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	return json.Unmarshal([]byte(trimmed), into)
}

func inspectWindowsHosts() *diagHostsInfo {
	path := filepath.Join(windowsSystemRoot(), "System32", "drivers", "etc", "hosts")
	info := &diagHostsInfo{Path: path}
	fi, err := os.Lstat(path)
	if err != nil {
		info.Error = describe(err)
		return info
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		info.ReparsePoint = true
	}
	data, err := os.ReadFile(path)
	if err != nil {
		info.Error = describe(err)
		return info
	}
	info.Readable = true
	const begin = "# BEGIN AI Exit Guard model hosts"
	const end = "# END AI Exit Guard model hosts"
	inBlock := false
	hasBegin, hasEnd := false, false
	mapped := map[string]bool{}
	for _, h := range mappedHosts {
		mapped[strings.ToLower(h)] = true
	}
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == begin {
			inBlock = true
			hasBegin = true
			continue
		}
		if line == end {
			inBlock = false
			hasEnd = true
			continue
		}
		if inBlock {
			if line != "" && !strings.HasPrefix(line, "#") {
				info.GuardEntryCount++
			}
			continue
		}
		clean := strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if clean == "" {
			continue
		}
		fields := strings.Fields(clean)
		if len(fields) < 2 {
			continue
		}
		for _, host := range fields[1:] {
			h := strings.ToLower(strings.TrimSuffix(host, "."))
			if mapped[h] || aiHost(h) {
				if len(info.Conflicts) < 20 {
					info.Conflicts = append(info.Conflicts, fields[0]+" "+h)
				}
			}
		}
	}
	info.HasGuardBlock = hasBegin && hasEnd && info.GuardEntryCount > 0
	return info
}

func collectPlatformDiagnostics(ctx context.Context) diagPlatformInfo {
	info := diagPlatformInfo{
		Hosts:    inspectWindowsHosts(),
		EnvProxy: diagProxyEnv{Process: collectEnvProxy()},
	}

	// Single fast PowerShell snapshot for Windows OS, WinINet proxy, user/machine proxy env vars,
	// DNS servers, DNS cache for AI hosts, listeners on 443/39178, and AI/VPN/WSL processes + sockets.
	const psScript = `
$osReg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$osVer = "$($osReg.ProductName) $($osReg.DisplayVersion) (Build $($osReg.CurrentBuild).$($osReg.UBR))"

$inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$wininet = @{
  ProxyEnable = "$($inet.ProxyEnable)"
  ProxyServer = "$($inet.ProxyServer)"
  AutoConfigURL = "$($inet.AutoConfigURL)"
  ProxyOverride = "$($inet.ProxyOverride)"
}

$envKeys = @('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY','OPENAI_BASE_URL','ANTHROPIC_BASE_URL')
$userEnv = @{}
$machEnv = @{}
foreach($k in $envKeys){
  $uv = [Environment]::GetEnvironmentVariable($k,'User')
  if($uv){ $userEnv[$k] = $uv }
  $mv = [Environment]::GetEnvironmentVariable($k,'Machine')
  if($mv){ $machEnv[$k] = $mv }
}

$procMap = @{}
$procList = @()
foreach($p in (Get-Process)){
  $procMap[$p.Id] = $p.ProcessName
  $procList += $p.ProcessName
}

$listeners = @(Get-NetTCPConnection -State Listen | Where-Object { $_.LocalPort -in 443,39178 } | ForEach-Object {
  @{
    address = "$($_.LocalAddress)"
    port = [int]$_.LocalPort
    pid = [int]$_.OwningProcess
    process = "$($procMap[[int]$_.OwningProcess])"
  }
})

$aiPat = 'codex|claude|antigravity|language_server|t3 code|cursor'
$aiPids = @{}
foreach($kv in $procMap.GetEnumerator()){
  if($kv.Value -match $aiPat){ $aiPids[$kv.Key] = $kv.Value }
}

$dnsCache = @(Get-DnsClientCache | Where-Object {
  $_.Name -match '(openai|chatgpt|oaistatic|oaiusercontent|claude|anthropic|googleapis|antigravity)'
} | Select-Object -First 80 | ForEach-Object {
  @{ name="$($_.Name)"; type="$($_.Type)"; data="$($_.Data)" }
})

$ipToHost = @{}
foreach($rr in $dnsCache){
  if($rr.data -and -not $ipToHost.ContainsKey($rr.data)){ $ipToHost[$rr.data] = $rr.name }
}

$aiSockets = @()
if($aiPids.Count -gt 0){
  $tcp = @(Get-NetTCPConnection | Where-Object { $aiPids.ContainsKey([int]$_.OwningProcess) -and $_.State -in 'Established','SynSent','CloseWait','TimeWait' } | Select-Object -First 64)
  foreach($t in $tcp){
    $ra = "$($t.RemoteAddress)"
    $aiSockets += @{
      process = "$($aiPids[[int]$t.OwningProcess])"
      proto = 'tcp'
      localPort = [int]$t.LocalPort
      remoteAddr = $ra
      remotePort = [int]$t.RemotePort
      state = "$($t.State)"
      matchedHost = "$($ipToHost[$ra])"
    }
  }
  $udp = @(Get-NetUDPEndpoint | Where-Object { $aiPids.ContainsKey([int]$_.OwningProcess) } | Select-Object -First 24)
  foreach($u in $udp){
    $aiSockets += @{
      process = "$($aiPids[[int]$u.OwningProcess])"
      proto = 'udp'
      localPort = [int]$u.LocalPort
      remoteAddr = "$($u.LocalAddress)"
      remotePort = 0
      state = 'bound'
      matchedHost = ''
    }
  }
}

$dnsServers = @(Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses.Count -gt 0 } | ForEach-Object {
  "$($_.InterfaceAlias): $($_.ServerAddresses -join ',')"
} | Select-Object -First 20)

$res = @{
  osVersion = $osVer
  wininet = $wininet
  userEnv = $userEnv
  machineEnv = $machEnv
  processes = $procList
  listeners = $listeners
  dnsCache = $dnsCache
  aiSockets = $aiSockets
  dnsServers = $dnsServers
}
ConvertTo-Json -InputObject $res -Depth 6 -Compress
`

	var snap struct {
		OSVersion  string            `json:"osVersion"`
		WinINet    map[string]string `json:"wininet"`
		UserEnv    map[string]string `json:"userEnv"`
		MachineEnv map[string]string `json:"machineEnv"`
		Processes  []string          `json:"processes"`
		Listeners  []diagListener    `json:"listeners"`
		DNSCache   []struct {
			Name string `json:"name"`
			Type string `json:"type"`
			Data string `json:"data"`
		} `json:"dnsCache"`
		AISockets []struct {
			Process     string `json:"process"`
			Proto       string `json:"proto"`
			LocalPort   int    `json:"localPort"`
			RemoteAddr  string `json:"remoteAddr"`
			RemotePort  int    `json:"remotePort"`
			State       string `json:"state"`
			MatchedHost string `json:"matchedHost"`
		} `json:"aiSockets"`
		DNSServers []string `json:"dnsServers"`
	}

	if err := runPowerShellJSON(ctx, psScript, 8*time.Second, &snap); err != nil {
		info.Notes = append(info.Notes, "powershell_snapshot_error: "+describe(err))
	} else {
		info.OSVersion = strings.TrimSpace(snap.OSVersion)
		if len(snap.WinINet) > 0 {
			clean := map[string]string{}
			for k, v := range snap.WinINet {
				v = strings.TrimSpace(v)
				if v == "" {
					continue
				}
				if k == "ProxyServer" || k == "AutoConfigURL" {
					v = sanitizeProxyValue(v)
				}
				clean[k] = v
			}
			if len(clean) > 0 {
				info.WinINetProxy = clean
			}
		}
		if len(snap.UserEnv) > 0 {
			info.EnvProxy.User = map[string]string{}
			for k, v := range snap.UserEnv {
				info.EnvProxy.User[k] = sanitizeProxyValue(v)
			}
		}
		if len(snap.MachineEnv) > 0 {
			info.EnvProxy.Machine = map[string]string{}
			for k, v := range snap.MachineEnv {
				info.EnvProxy.Machine[k] = sanitizeProxyValue(v)
			}
		}
		info.Listeners = snap.Listeners
		info.DNSServers = snap.DNSServers
		for _, rr := range snap.DNSCache {
			info.DNSCacheAI = append(info.DNSCacheAI, diagDNSCacheEntry{
				Name: strings.TrimSuffix(rr.Name, "."),
				Type: rr.Type,
				Data: rr.Data,
			})
		}

		procCounts := map[string]int{}
		procKinds := map[string]string{}
		for _, p := range snap.Processes {
			kind := classifyProcessKind(p)
			if kind == "" {
				continue
			}
			if kind == "wsl" {
				info.WSLDetected = true
			}
			key := strings.ToLower(p)
			procCounts[key]++
			procKinds[key] = kind
		}
		for name, cnt := range procCounts {
			info.Processes = append(info.Processes, diagProcess{
				Name:  name,
				Count: cnt,
				Kind:  procKinds[name],
			})
		}
		sort.Slice(info.Processes, func(i, j int) bool {
			if info.Processes[i].Kind != info.Processes[j].Kind {
				return info.Processes[i].Kind < info.Processes[j].Kind
			}
			return info.Processes[i].Name < info.Processes[j].Name
		})

		for _, s := range snap.AISockets {
			cls := "udp-bound"
			if s.Proto == "tcp" {
				cls = classifyRemoteAddr(s.RemoteAddr, s.RemotePort)
			}
			remoteAddr := s.RemoteAddr
			// Only keep exact IP for loopback/fake-ip; external IPs aren't needed unless debugging route
			if cls == "external" {
				remoteAddr = ""
			}
			info.AISockets = append(info.AISockets, diagSocket{
				Process:     s.Process,
				Proto:       s.Proto,
				LocalPort:   s.LocalPort,
				RemoteClass: cls,
				RemoteAddr:  remoteAddr,
				RemotePort:  s.RemotePort,
				State:       s.State,
				MatchedHost: s.MatchedHost,
			})
		}
	}

	// Best-effort WinHTTP proxy check
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	netsh := filepath.Join(windowsSystemRoot(), "System32", "netsh.exe")
	if out, err := exec.CommandContext(c, netsh, "winhttp", "show", "proxy").Output(); err == nil {
		var lines []string
		for _, l := range strings.Split(string(out), "\n") {
			l = strings.TrimSpace(l)
			if l != "" && !strings.HasPrefix(l, "Current WinHTTP") {
				lines = append(lines, sanitizeProxyValue(l))
			}
		}
		info.WinHTTPProxy = truncateText(strings.Join(lines, " | "), 300)
	}

	return info
}
