package main

import (
	"net"
	"testing"
	"time"
)

func TestNormalizeHost(t *testing.T) {
	good := []string{"example.org", "WWW.Example.org.", "sub.domain.example.co.uk", "xn--bcher-kva.example.org"}
	for _, h := range good {
		if _, ok := normalizeHost(h); !ok {
			t.Errorf("borde godkännas: %q", h)
		}
	}
	bad := []string{"", "localhost", "127.0.0.1", "10.0.0.1", "example", "intern.local", "a b.example.org",
		"http://example.org", "example.org/path", "[::1]", "1.2.3.4", "host.internal"}
	for _, h := range bad {
		if _, ok := normalizeHost(h); ok {
			t.Errorf("borde nekas: %q", h)
		}
	}
}

func TestIsPublicIP(t *testing.T) {
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if !isPublicIP(net.ParseIP(s)) {
			t.Errorf("borde vara publik: %s", s)
		}
	}
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254",
		"100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fc00::1", "::ffff:10.0.0.1", "224.0.0.1", "2002:a00:1::1"} {
		if isPublicIP(net.ParseIP(s)) {
			t.Errorf("borde vara blockerad: %s", s)
		}
	}
}

func newTestServer() *server {
	return &server{
		cfg:   config{secret: []byte("0123456789abcdef"), perIPHour: 2, hostCooldown: time.Minute, dailyCap: 100},
		ips:   map[string][]time.Time{},
		scans: map[string][]time.Time{},
		hosts: map[string]time.Time{},
	}
}

func TestRateLimit(t *testing.T) {
	s := newTestServer()
	if ok, _ := s.allowScan("ip", "h1"); !ok {
		t.Fatal("första skanningen ska tillåtas")
	}
	if ok, _ := s.allowScan("ip", "h1"); ok {
		t.Fatal("samma mål direkt igen ska nekas")
	}
	if ok, _ := s.allowScan("ip", "h2"); !ok {
		t.Fatal("andra målet ska tillåtas")
	}
	if ok, _ := s.allowScan("ip", "h3"); ok {
		t.Fatal("tredje skanningen ska nekas av IP-gränsen")
	}
}

func TestToken(t *testing.T) {
	s := newTestServer()
	if s.token("a.org") != s.token("a.org") || s.token("a.org") == s.token("b.org") || len(s.token("a.org")) != 32 {
		t.Fatal("token ska vara stabil, unik per domän och 32 tecken")
	}
}

func TestBuildBOMWithoutTLS(t *testing.T) {
	b := buildBOM("example.org", nil, nil, "not-supported", "")
	if b["specVersion"] != "1.6" || b["bomFormat"] != "CycloneDX" {
		t.Fatal("ogiltig CBOM")
	}
	comps, ok := b["components"].([]obj)
	if !ok || len(comps) != 1 {
		t.Fatal("förväntade bara värdkomponenten")
	}
}

func TestBlocklistFromEnvList(t *testing.T) {
	s := newTestServer()
	s.cfg.blocklist = parseList("Blocked.org, other.net")
	if !s.blocked("blocked.org") || !s.blocked("a.blocked.org") || !s.blocked("other.net") {
		t.Fatal("spärrade domäner ska blockeras, även underdomäner")
	}
	if s.blocked("example.org") || s.blocked("notblocked.org") {
		t.Fatal("andra domäner ska inte blockeras")
	}
}
