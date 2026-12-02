package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const ingressIP = "127.0.0.2"

// These names are exclusive to AI services. Shared Google OAuth hosts are only
// accepted by the explicit relay, never redirected for the entire machine.
var mappedHosts = slices.Concat(aiDomains, []string{
	"www.claude.ai", "api.claude.ai", "api.anthropic.com", "platform.claude.com", "console.anthropic.com", "platform.claude.ai",
	"www.chatgpt.com", "ab.chatgpt.com", "ws.chatgpt.com", "chat.openai.com", "api.openai.com", "auth.openai.com",
	"auth0.openai.com", "platform.openai.com", "auth.chatgpt.com", "cdn.oaistatic.com", "files.oaiusercontent.com",
	geminiAPI,
})

type helloReader struct {
	net.Conn
	reader io.Reader
}

func (c helloReader) Read(p []byte) (int, error) { return c.reader.Read(p) }

// Only inspect the name from ClientHello. Never send a TLS alert or impersonate
// the origin. The complete, original TLS stream goes through Guard unchanged.
func (c helloReader) Write(p []byte) (int, error) { return len(p), nil }

func clientHelloName(client net.Conn, input io.Reader) (string, []byte) {
	var prefix bytes.Buffer
	var name string
	capture := helloReader{client, io.TeeReader(io.LimitReader(input, 65536), &prefix)}
	inspector := tls.Server(capture, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		name = strings.ToLower(strings.TrimSuffix(h.ServerName, "."))
		return nil, errors.New("finished inspection")
	}})
	_ = inspector.Handshake()
	return name, prefix.Bytes()
}

type ingressEvent struct {
	At     int64  `json:"at"`
	Kind   string `json:"kind"`
	Host   string `json:"host,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type ingressSnapshot struct {
	Accepted        int64          `json:"accepted"`
	NonLoopback     int64          `json:"nonLoopback"`
	Saturated       int64          `json:"saturated"`
	EmptySNI        int64          `json:"emptySni"`
	UnmappedSNI     int64          `json:"unmappedSni"`
	RelayDialFailed int64          `json:"relayDialFailed"`
	ConnectRejected int64          `json:"connectRejected"`
	Forwarded       int64          `json:"forwarded"`
	UnmappedHosts   []string       `json:"unmappedHosts,omitempty"`
	RecentEvents    []ingressEvent `json:"recentEvents,omitempty"`
}

type ingressStats struct {
	mu              sync.Mutex
	accepted        int64
	nonLoopback     int64
	saturated       int64
	emptySNI        int64
	unmappedSNI     int64
	relayDialFailed int64
	connectRejected int64
	forwarded       int64
	unmappedHosts   []string
	recent          []ingressEvent
}

func (s *ingressStats) recordEvent(kind, host, detail string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.recent) == 32 {
		copy(s.recent, s.recent[1:])
		s.recent = s.recent[:31]
	}
	s.recent = append(s.recent, ingressEvent{
		At:     time.Now().Unix(),
		Kind:   kind,
		Host:   host,
		Detail: detail,
	})
}

func (s *ingressStats) recordUnmapped(host string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.unmappedSNI++
	if host != "" && !slices.Contains(s.unmappedHosts, host) {
		if len(s.unmappedHosts) >= 16 {
			copy(s.unmappedHosts, s.unmappedHosts[1:])
			s.unmappedHosts = s.unmappedHosts[:15]
		}
		s.unmappedHosts = append(s.unmappedHosts, host)
	}
	s.mu.Unlock()
	s.recordEvent("unmapped_sni", host, "")
}

func (s *ingressStats) snapshot() ingressSnapshot {
	if s == nil {
		return ingressSnapshot{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	hosts := append([]string(nil), s.unmappedHosts...)
	events := append([]ingressEvent(nil), s.recent...)
	return ingressSnapshot{
		Accepted:        s.accepted,
		NonLoopback:     s.nonLoopback,
		Saturated:       s.saturated,
		EmptySNI:        s.emptySNI,
		UnmappedSNI:     s.unmappedSNI,
		RelayDialFailed: s.relayDialFailed,
		ConnectRejected: s.connectRejected,
		Forwarded:       s.forwarded,
		UnmappedHosts:   hosts,
		RecentEvents:    events,
	}
}

func ingressAllowed(name string) bool {
	if !validHostname(name) {
		return false
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if slices.Contains(mappedHosts, name) {
		return true
	}
	if name == geminiAPI {
		return true
	}
	for _, domain := range aiDomains {
		if name == domain || strings.HasSuffix(name, "."+domain) {
			return true
		}
	}
	return false
}

func forwardTLS(client net.Conn, relay string, stats *ingressStats) {
	defer client.Close()
	client.SetDeadline(time.Now().Add(8 * time.Second))
	name, prefix := clientHelloName(client, client)
	if name == "" {
		if stats != nil {
			stats.mu.Lock()
			stats.emptySNI++
			stats.mu.Unlock()
			stats.recordEvent("empty_sni", "", fmt.Sprintf("prefixBytes=%d", len(prefix)))
		}
		return
	}
	if !validHostname(name) || !ingressAllowed(name) {
		stats.recordUnmapped(name)
		return
	}
	peer, err := net.DialTimeout("tcp4", relay, 2*time.Second)
	if err != nil {
		if stats != nil {
			stats.mu.Lock()
			stats.relayDialFailed++
			stats.mu.Unlock()
			stats.recordEvent("relay_dial_failed", name, describe(err))
		}
		return
	}
	defer peer.Close()
	// The local relay can retry an upstream handshake once before replying
	// to CONNECT. Keep this socket open for both attempts.
	peer.SetDeadline(time.Now().Add(2*(upstreamDialTimeout+upstreamHandshakeTimeout) + probeRetryDelay + 2*time.Second))
	target := net.JoinHostPort(name, "443")
	if _, err = fmt.Fprintf(peer, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		if stats != nil {
			stats.mu.Lock()
			stats.connectRejected++
			stats.mu.Unlock()
			stats.recordEvent("connect_write_failed", name, describe(err))
		}
		return
	}
	headers := &io.LimitedReader{R: peer, N: 32768}
	response := bufio.NewReaderSize(headers, 4096)
	res, err := http.ReadResponse(response, &http.Request{Method: "CONNECT"})
	if res != nil && res.Body != nil {
		defer res.Body.Close()
	}
	if err != nil || res.StatusCode != http.StatusOK {
		if stats != nil {
			detail := ""
			if err != nil {
				detail = describe(err)
			} else {
				detail = fmt.Sprintf("HTTP %d", res.StatusCode)
			}
			stats.mu.Lock()
			stats.connectRejected++
			stats.mu.Unlock()
			stats.recordEvent("connect_rejected", name, detail)
		}
		return
	}
	headers.N = 1 << 62
	if _, err = peer.Write(prefix); err != nil {
		return
	}
	if stats != nil {
		stats.mu.Lock()
		stats.forwarded++
		stats.mu.Unlock()
		stats.recordEvent("forwarded", name, "")
	}
	peer.SetDeadline(time.Time{})
	client.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(peer, client)
		closeWrite(peer)
		close(done)
	}()
	_, peerErr := io.Copy(client, response)
	closeWrite(client)
	if peerErr != nil {
		client.Close()
	}
	<-done
}

func serveIngress(ctx context.Context, ln net.Listener, relay string) error {
	return serveIngressWithStats(ctx, ln, relay, nil)
}

func serveIngressWithStats(ctx context.Context, ln net.Listener, relay string, stats *ingressStats) error {
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	defer ln.Close()
	slots := make(chan struct{}, 512)
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		if stats != nil {
			stats.mu.Lock()
			stats.accepted++
			stats.mu.Unlock()
		}
		addr, ok := c.RemoteAddr().(*net.TCPAddr)
		if !ok || !addr.IP.IsLoopback() {
			if stats != nil {
				stats.mu.Lock()
				stats.nonLoopback++
				stats.mu.Unlock()
			}
			c.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); forwardTLS(c, relay, stats) }()
		default:
			if stats != nil {
				stats.mu.Lock()
				stats.saturated++
				stats.mu.Unlock()
				stats.recordEvent("saturated", "", "")
			}
			c.Close()
		}
	}
}
