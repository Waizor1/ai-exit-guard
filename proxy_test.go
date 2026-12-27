package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSelectiveTunnel(t *testing.T) {
	for _, h := range []string{"claude.ai", "API.ANTHROPIC.COM.", "auth.openai.com", "sub.chatgpt.com"} {
		if !aiHost(h) {
			t.Fatalf("expected route %s", h)
		}
	}
	for _, h := range []string{"evilchatgpt.com", "openai.com.example.org", "example.com", "127.0.0.1"} {
		if aiHost(h) {
			t.Fatalf("unexpected route %s", h)
		}
	}
	for _, kind := range []string{"http", "socks5"} {
		t.Run(kind, func(t *testing.T) {
			ln, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer ln.Close()
			h, p, _ := net.SplitHostPort(ln.Addr().String())
			port, _ := strconv.Atoi(p)
			spec := proxySpec{Scheme: kind, Host: h, Port: port, User: "demo", Password: "local"}
			spec.gate = &relayGate{}
			spec.gate.set(time.Now().Add(time.Minute))
			defer spec.gate.set(time.Time{})
			spec.flows = &liveFlows{peers: make(map[string]string), recordEvents: true}
			done := make(chan bool, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					done <- false
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				b := bufio.NewReader(c)
				ok := false
				if kind == "http" {
					r, err := http.ReadRequest(b)
					ok = err == nil && r.Host == "api.openai.com:443" && r.Header.Get("Proxy-Authorization") == "Basic ZGVtbzpsb2NhbA=="
					io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
				} else {
					read := func(n int) string { x := make([]byte, n); _, _ = io.ReadFull(b, x); return string(x) }
					ok = read(3) == "\x05\x01\x02"
					c.Write([]byte{5, 2})
					ok = ok && read(12) == "\x01\x04demo\x05local"
					c.Write([]byte{1, 0})
					ok = ok && read(5) == "\x05\x01\x00\x03\x0e" && read(16) == "api.openai.com\x01\xbb"
					c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				}
				line, _ := b.ReadString('\n')
				io.WriteString(c, "pong\n")
				done <- ok && line == "ping\n"
			}()
			local := httptest.NewServer(spec)
			defer local.Close()
			c, e := net.DialTimeout("tcp", strings.TrimPrefix(local.URL, "http://"), time.Second)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(4 * time.Second))
			io.WriteString(c, "CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
			r := bufio.NewReader(c)
			response, e := http.ReadResponse(r, &http.Request{Method: "CONNECT"})
			if e != nil || response.StatusCode != 200 {
				t.Fatalf("connect: %v %v", response, e)
			}
			if rows := spec.flows.desktopSnapshot(); len(rows) != 1 || rows[0].Status != "active" || rows[0].Domain != "api.openai.com" {
				t.Fatal("missing active desktop flow")
			}
			if got := spec.flows.snapshot()[c.LocalAddr().String()]; got != "api.openai.com" {
				t.Fatalf("active tunnel not attributed: %q", got)
			}
			io.WriteString(c, "ping\n")
			reply, _ := r.ReadString('\n')
			if reply != "pong\n" || !<-done {
				t.Fatal("tunnel did not pass traffic/authentication")
			}
		})
	}
}
func TestProxyDoesNotFallBack(t *testing.T) {
	s := proxySpec{Scheme: "http", Host: "127.0.0.1", Port: 0}
	if _, err := s.tunnel(context.Background(), "claude.ai"); err == nil {
		t.Fatal("unexpected direct connection")
	}
	for _, host := range []string{"example.com:443", "claude.ai:22"} {
		r := httptest.NewRequest("CONNECT", "http://localhost", nil)
		r.Host = host
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
}

func TestAntigravityRouting(t *testing.T) {
	system := "daily-cloudcode-pa.googleapis.com"
	if !aiHost(system) || !strings.Contains(pac(), system) {
		t.Fatal("Antigravity backend must route via PAC; shared sign-in requires explicit proxy")
	}
	for _, host := range []string{"oauth2.googleapis.com", "www.googleapis.com", "play.googleapis.com"} {
		if !aiHost(host) || strings.Contains(pac(), host) {
			t.Fatalf("shared Google sign-in host %s must be accepted only by explicitly proxied clients", host)
		}
	}
	for _, host := range []string{"www.googleapis.com.example.org", "sub.www.googleapis.com", "accounts.google.com.example.org", "x.oauth2.googleapis.com", "drive.google.com", "mail.google.com", "unknown.googleapis.com", "example.run.app"} {
		if aiHost(host) {
			t.Fatal("unexpected Google route", host)
		}
	}
}

var expectedFlowHosts = []string{
	"flow.google.com", "flow.google", "aisandbox-pa.googleapis.com", "enterprise-aisandbox-pa.googleapis.com",
}

func TestGoogleFlowExactRoute(t *testing.T) {
	for _, name := range expectedFlowHosts {
		for _, host := range []string{name, strings.ToUpper(name) + "."} {
			if !aiHost(host) || !ingressAllowed(host) || serviceForHost(host) != "Antigravity" {
				t.Errorf("missing Google Flow route for %q", host)
			}
		}
		for _, host := range []string{"sub." + name, "not" + name, name + ".example.org"} {
			if aiHost(host) || ingressAllowed(host) || serviceForHost(host) != "" {
				t.Errorf("unexpected Google Flow route for %q", host)
			}
		}
	}
	if aiHost("labs.google") || ingressAllowed("labs.google") || serviceForHost("labs.google") != "" {
		t.Error("labs.google must stay outside the proxy")
	}
}

func TestPACScopesSharedGoogleToItsClient(t *testing.T) {
	for _, path := range []string{"/guard.pac", "/antigravity.pac"} {
		r := httptest.NewRequest("GET", path, nil)
		w := httptest.NewRecorder()
		(&serviceRelay{}).ServeHTTP(w, r)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "api.anthropic.com") && !strings.Contains(w.Body.String(), "anthropic.com") {
			t.Fatal(path, w.Code)
		}
		domains, exact, ok := strings.Cut(w.Body.String(), ", exact=")
		for _, host := range expectedFlowHosts {
			quoted := `"` + host + `"`
			if !ok || strings.Contains(domains, quoted) || !strings.Contains(exact, quoted) {
				t.Fatal("Flow must be an exact PAC destination", path, host)
			}
		}
		if strings.Contains(w.Body.String(), googleHost) != (path == "/antigravity.pac") {
			t.Fatal("Google sign-in leaked outside its app", path)
		}
		for _, h := range []string{"labs.google", "github.com", "opencode.ai", "models.opencode.ai", "registry.npmjs.org"} {
			if strings.Contains(w.Body.String(), h) {
				t.Fatal("non-AI tool captured", h)
			}
		}
	}
}

func TestValidHostnameRejectsInjection(t *testing.T) {
	bad := []string{
		"",
		".",
		".openai.com",
		"api..openai.com",
		"api.openai.com..",
		"-api.openai.com",
		"api-.openai.com",
		"evil\r\nHost: attacker.com\r\n\r\n.openai.com",
		"evil\n.claude.ai",
		"evil\r.claude.ai",
		"foo bar.openai.com",
		"foo\t.openai.com",
		"foo:443.openai.com",
		"foo/bar.openai.com",
		"foo@bar.openai.com",
		strings.Repeat("a", 64) + ".openai.com",
		strings.Repeat("a.", 128) + "openai.com",
	}
	spec := proxySpec{Scheme: "http", Host: "127.0.0.1", Port: 1}
	for _, h := range bad {
		if validHostname(h) {
			t.Errorf("validHostname(%q) = true, want false", h)
		}
		if aiHost(h) {
			t.Errorf("aiHost(%q) = true, want false", h)
		}
		if ingressAllowed(h) {
			t.Errorf("ingressAllowed(%q) = true, want false", h)
		}
		if _, err := spec.tunnel(context.Background(), h); err == nil {
			t.Errorf("tunnel(%q) unexpectedly succeeded", h)
		}
	}
}

func TestTunnelPreservesBufferedBytesAndHalfClose(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		br := bufio.NewReader(c)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		// Coalesce CONNECT response and initial tunnel payload in one write.
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\nearly-bytes\n")
		// Wait for client's half-close EOF before replying with final payload.
		reqData, err := io.ReadAll(br)
		if err == nil && string(reqData) == "client-payload" {
			_, _ = io.WriteString(c, "after-half-close\n")
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(p)
	spec := proxySpec{Scheme: "http", Host: h, Port: port}
	spec.gate = &relayGate{}
	spec.gate.set(time.Now().Add(time.Minute))
	defer spec.gate.set(time.Time{})

	local := httptest.NewServer(spec)
	defer local.Close()

	rawConn, err := net.DialTimeout("tcp4", strings.TrimPrefix(local.URL, "http://"), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = io.WriteString(rawConn, "CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
	br := bufio.NewReader(rawConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("connect failed: %v %v", resp, err)
	}
	resp.Body.Close()

	_, _ = io.WriteString(rawConn, "client-payload")
	if err := rawConn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read after half-close failed: %v", err)
	}
	want := "early-bytes\nafter-half-close\n"
	if string(got) != want {
		t.Fatalf("got %q, want %q", string(got), want)
	}
}

func TestProxySpecRejectsSelfLoopsAndNormalizesTunnelHost(t *testing.T) {
	bad := []proxySpec{
		{Scheme: "http", Host: "127.0.0.1", Port: 39178},
		{Scheme: "http", Host: "127.0.0.5", Port: 39178},
		{Scheme: "http", Host: "localhost", Port: 39178},
		{Scheme: "http", Host: "LOCALHOST.", Port: 39178},
		{Scheme: "http", Host: "::1", Port: 39178},
		{Scheme: "http", Host: "[::1]", Port: 39178},
		{Scheme: "http", Host: "::ffff:127.0.0.1", Port: 39178},
		{Scheme: "http", Host: "0.0.0.0", Port: 39178},
		{Scheme: "http", Host: "::", Port: 39178},
		{Scheme: "http", Host: "127.0.0.2", Port: 443},
		{Scheme: "http", Host: "::ffff:127.0.0.2", Port: 443},
		{Scheme: "http", Host: "0.0.0.0", Port: 443},
	}
	for _, spec := range bad {
		if spec.valid() {
			t.Errorf("self-loop proxy %+v unexpectedly valid", spec)
		}
	}
	good := []proxySpec{
		{Scheme: "http", Host: "127.0.0.1", Port: 7890},
		{Scheme: "socks5", Host: "localhost", Port: 10808},
		{Scheme: "http", Host: "::1", Port: 1080},
		{Scheme: "https", Host: "proxy.example.com", Port: 443},
	}
	for _, spec := range good {
		if !spec.valid() {
			t.Errorf("valid proxy %+v unexpectedly rejected", spec)
		}
	}

	// Verify tunnel normalizes uppercase + trailing dot before upstream CONNECT dial.
	seenHost := make(chan string, 1)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err == nil {
			seenHost <- req.Host
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(p)
	conn, err := (proxySpec{Scheme: "http", Host: h, Port: port}).tunnel(context.Background(), "API.OPENAI.COM.")
	if err != nil {
		t.Fatalf("tunnel failed: %v", err)
	}
	conn.Close()
	if got := <-seenHost; got != "api.openai.com:443" {
		t.Fatalf("upstream CONNECT host = %q, want api.openai.com:443", got)
	}
}

func TestProbeClientTimeoutBudget(t *testing.T) {
	spec := proxySpec{Scheme: "socks5", Host: "95.134.19.87", Port: 10000}
	c := spec.probeClient()
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatal("probeClient transport is not *http.Transport")
	}
	if tr.TLSHandshakeTimeout < 10*time.Second {
		t.Fatalf("TLSHandshakeTimeout = %v, want >= 10s", tr.TLSHandshakeTimeout)
	}
	if tr.ResponseHeaderTimeout < 10*time.Second {
		t.Fatalf("ResponseHeaderTimeout = %v, want >= 10s", tr.ResponseHeaderTimeout)
	}
	if c.Timeout < 15*time.Second {
		t.Fatalf("Timeout = %v, want >= 15s", c.Timeout)
	}
}
