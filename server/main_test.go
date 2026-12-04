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
		cfg:   config{secret: []byte("0123456789abcdef"), perIPHour: 2, hostCooldown: time.Minute, dailyCap: 100, mailDailyCap: 2},
		ips:   map[string][]time.Time{},
		scans: map[string][]time.Time{},
		hosts: map[string]time.Time{},
		rl:    map[string][]time.Time{},
		pend:  map[string]*pending{},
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

func TestAllowNAndMailCap(t *testing.T) {
	s := newTestServer()
	if !s.allowN("k", 2, time.Hour) || !s.allowN("k", 2, time.Hour) || s.allowN("k", 2, time.Hour) {
		t.Fatal("allowN ska släppa igenom exakt två")
	}
	if !s.allowMailToday() || !s.allowMailToday() || s.allowMailToday() {
		t.Fatal("dagstaket för e-post ska vara två")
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

func TestEmailMatchesHost(t *testing.T) {
	yes := [][2]string{{"anna@techstage.se", "www.techstage.se"}, {"anna@techstage.se", "techstage.se"}}
	for _, c := range yes {
		if !emailMatchesHost(c[0], c[1]) {
			t.Errorf("borde matcha: %v", c)
		}
	}
	no := [][2]string{{"anna@gmail.com", "techstage.se"}, {"anna@shop.techstage.se", "techstage.se"}, {"anna@se", "techstage.se"}, {"anna@xtechstage.se", "techstage.se"}}
	for _, c := range no {
		if emailMatchesHost(c[0], c[1]) {
			t.Errorf("borde inte matcha: %v", c)
		}
	}
}

func TestCleanNameAndEmail(t *testing.T) {
	if n, ok := cleanName("  Anna   Svensson "); !ok || n != "Anna Svensson" {
		t.Error("giltigt namn nekades")
	}
	for _, bad := range []string{"A", "<b>Anna</b>", "Anna 123", "Anna\nSvensson!"} {
		if _, ok := cleanName(bad); ok {
			t.Errorf("namn borde nekas: %q", bad)
		}
	}
	if e, ok := cleanEmail(" Anna@TechStage.se "); !ok || e != "anna@techstage.se" {
		t.Error("giltig e-post nekades")
	}
	for _, bad := range []string{"", "a b@x.se", "a@b", "\"x\"@y.se", "Anna <a@b.se>", "a@b.se,c@d.se"} {
		if _, ok := cleanEmail(bad); ok {
			t.Errorf("e-post borde nekas: %q", bad)
		}
	}
}

func TestSessionToken(t *testing.T) {
	s := newTestServer()
	tok := s.signSession(session{Host: "a.org", Email: "x@a.org", Name: "X Y", Exp: time.Now().Add(time.Minute).Unix()})
	if ss, ok := s.checkSession(tok, "a.org"); !ok || ss.Email != "x@a.org" {
		t.Fatal("giltig token nekades")
	}
	if _, ok := s.checkSession(tok, "b.org"); ok {
		t.Fatal("token för fel värdnamn godkändes")
	}
	if _, ok := s.checkSession(tok+"x", "a.org"); ok {
		t.Fatal("manipulerad token godkändes")
	}
	old := s.signSession(session{Host: "a.org", Exp: time.Now().Add(-time.Minute).Unix()})
	if _, ok := s.checkSession(old, "a.org"); ok {
		t.Fatal("utgången token godkändes")
	}
}

func TestCodeFormat(t *testing.T) {
	for i := 0; i < 50; i++ {
		c := newCode()
		if len(c) != 6 {
			t.Fatalf("koden ska vara sex siffror: %q", c)
		}
	}
}

func TestRefund(t *testing.T) {
	s := newTestServer()
	if !s.allowN("k", 1, time.Hour) || !s.allowMailToday() {
		t.Fatal("första försöket ska tillåtas")
	}
	s.refund("k")
	if !s.allowN("k", 1, time.Hour) || !s.allowMailToday() {
		t.Fatal("efter återbetalning ska ett nytt försök tillåtas")
	}
}
