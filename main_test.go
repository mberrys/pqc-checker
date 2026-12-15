package main

import (
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestParseTarget(t *testing.T) {
	ok := []struct {
		in   string
		host string
		port int
	}{
		{"example.com", "example.com", 443},
		{"  Example.COM  ", "example.com", 443},
		{"https://example.com/path?q=1#x", "example.com", 443},
		{"http://mail.example.com:993", "mail.example.com", 993},
		{"example.com:8443", "example.com", 8443},
	}
	for _, c := range ok {
		h, p, err := parseTarget(c.in)
		if err != nil || h != c.host || p != c.port {
			t.Errorf("parseTarget(%q) = %q %d %v, want %q %d", c.in, h, p, err, c.host, c.port)
		}
	}
	bad := []string{"", "https://", "localhost", "example.com:22", "example.com:80", "1.2.3.4", "a b.com", "user@example.com", "under_score.com"}
	for _, in := range bad {
		if _, _, err := parseTarget(in); err == nil {
			t.Errorf("parseTarget(%q) accepted", in)
		}
	}
}

func TestIsPublic(t *testing.T) {
	t.Setenv("DEV_ALLOW_PRIVATE", "")
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700::1111"} {
		if !isPublic(netip.MustParseAddr(s)) {
			t.Errorf("%s should be public", s)
		}
	}
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254",
		"100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fd00::1", "198.18.0.1", "240.0.0.1", "224.0.0.1"} {
		if isPublic(netip.MustParseAddr(s)) {
			t.Errorf("%s should not be public", s)
		}
	}
}

func TestLimiter(t *testing.T) {
	l := newLimiter(2, time.Minute)
	if !l.allow("a") || !l.allow("a") {
		t.Fatal("first two should pass")
	}
	if l.allow("a") {
		t.Fatal("third within the window should be refused")
	}
	if !l.allow("b") {
		t.Fatal("another address has its own budget")
	}
	short := newLimiter(1, time.Millisecond)
	short.allow("a")
	time.Sleep(5 * time.Millisecond)
	if !short.allow("a") {
		t.Fatal("budget should return after the window")
	}
}

func TestClientIP(t *testing.T) {
	req := func(xff ...string) string {
		r := httptest.NewRequest("GET", "/api/check", nil)
		r.RemoteAddr = "10.1.2.3:5555"
		for _, v := range xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		return clientIP(r)
	}

	t.Setenv("TRUST_PROXY", "")
	if got := req("6.6.6.6"); got != "10.1.2.3" {
		t.Errorf("untrusted proxy header used: %s", got)
	}

	t.Setenv("TRUST_PROXY", "1")
	if got := req("203.0.113.9"); got != "203.0.113.9" {
		t.Errorf("one proxy: got %s", got)
	}
	// A client that sends its own header must not choose the address the limit counts.
	if got := req("1.1.1.1, 2.2.2.2, 203.0.113.9"); got != "203.0.113.9" {
		t.Errorf("spoofed entries counted: got %s", got)
	}
	if got := req("1.1.1.1", "203.0.113.9"); got != "203.0.113.9" {
		t.Errorf("repeated header lines: got %s", got)
	}
	if got := req(); got != "10.1.2.3" {
		t.Errorf("no header: got %s", got)
	}

	t.Setenv("TRUST_PROXY", "true")
	if got := req("1.1.1.1, 203.0.113.9"); got != "203.0.113.9" {
		t.Errorf("TRUST_PROXY=true: got %s", got)
	}

	t.Setenv("TRUST_PROXY", "2")
	if got := req("1.1.1.1, 203.0.113.9, 198.51.100.7"); got != "203.0.113.9" {
		t.Errorf("two proxies: got %s", got)
	}
	if got := req("203.0.113.9"); got != "10.1.2.3" {
		t.Errorf("fewer hops than proxies: got %s", got)
	}
}
