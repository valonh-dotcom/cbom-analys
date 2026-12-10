package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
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
		"100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fc00::1", "::ffff:10.0.0.1", "224.0.0.1", "2002:a00:1::1", "fec0::1", "64:ff9b:1::1", "192.88.99.1"} {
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
	b := buildBOM("example.org", nil, nil, "not-supported", "", scanInfo{})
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

func TestHistoryPrune(t *testing.T) {
	s := newTestServer()
	s.cfg.retentionDays = 30
	s.record(histEntry{Time: time.Now().Add(-40 * 24 * time.Hour), Host: "old.org"})
	s.record(histEntry{Time: time.Now(), Host: "new.org"})
	if len(s.hist) != 1 || s.hist[0].Host != "new.org" {
		t.Fatal("gamla poster ska rensas efter lagringstiden")
	}
}

func TestCooldownLeft(t *testing.T) {
	s := newTestServer()
	s.cfg.hostCooldown = time.Minute
	s.hosts["k"] = time.Now()
	if s.cooldownLeft("k") <= 0 || s.cooldownLeft("annan") != 0 {
		t.Fatal("väntetiden ska gälla bara för den skannade webbplatsen")
	}
}

func TestCSVSafeAndDynBlock(t *testing.T) {
	if csvSafe("=1+1") != "'=1+1" || csvSafe("anna@x.se") != "anna@x.se" {
		t.Fatal("csvSafe fungerar inte")
	}
	s := newTestServer()
	s.dyn = []string{"spärrad.se"}
	if !s.blocked("www.spärrad.se") {
		t.Fatal("dynamiskt spärrad domän ska blockeras, även underdomäner")
	}
}

func TestAdminAuth(t *testing.T) {
	s := newTestServer()
	s.cfg.adminEmails = []string{"admin@x.se"}
	s.cfg.adminToken = "0123456789abcdef0123"
	mk := func(tok string) *http.Request {
		r := httptest.NewRequest("GET", "/admin/api/history", nil)
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		return r
	}
	exp := time.Now().Add(time.Minute).Unix()
	if who, ok := s.adminOK(httptest.NewRecorder(), mk(s.cfg.adminToken)); !ok || who != "token" {
		t.Fatal("ADMIN_TOKEN ska godkännas")
	}
	good := s.signSession(session{Host: "admin", Email: "admin@x.se", Exp: exp})
	if who, ok := s.adminOK(httptest.NewRecorder(), mk(good)); !ok || who != "admin@x.se" {
		t.Fatal("session för tillåten administratör ska godkännas")
	}
	notListed := s.signSession(session{Host: "admin", Email: "evil@x.se", Exp: exp})
	userTok := s.signSession(session{Host: "a.org", Email: "admin@x.se", Exp: exp})
	for name, tok := range map[string]string{"ej i listan": notListed, "användartoken": userTok, "ingen": "", "fel token": "nope"} {
		if _, ok := s.adminOK(httptest.NewRecorder(), mk(tok)); ok {
			t.Fatalf("ska nekas: %s", name)
		}
	}
}

func TestBlockItems(t *testing.T) {
	s := newTestServer()
	s.cfg.blocklist = []string{"env.org"}
	s.dyn = []string{"admin.org", "env.org"}
	items := s.blockItems()
	if len(items) != 2 || items[0].Source != "env" || items[0].Removable || items[1].Source != "admin" || !items[1].Removable {
		t.Fatalf("oväntad spärrlista: %+v", items)
	}
}

func TestUpstashClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		var cmd []string
		_ = json.NewDecoder(r.Body).Decode(&cmd)
		switch cmd[0] {
		case "ZRANGE":
			e, _ := json.Marshal(histEntry{Time: time.Now().UTC(), Event: "scan", Host: "a.org", Result: "ok"})
			out, _ := json.Marshal(obj{"result": []string{string(e)}})
			_, _ = w.Write(out)
		case "SMEMBERS":
			_, _ = w.Write([]byte(`{"result":["x.org","y.org"]}`))
		default:
			_, _ = w.Write([]byte(`{"result":1}`))
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	u := &upstash{url: srv.URL, token: "tok", hc: srv.Client()}
	h, err := u.loadHist(ctx, 10)
	if err != nil || len(h) != 1 || h[0].Host != "a.org" {
		t.Fatalf("historik: %v %+v", err, h)
	}
	b, err := u.loadBlocks(ctx)
	if err != nil || len(b) != 2 {
		t.Fatalf("spärrar: %v %v", err, b)
	}
	if err := u.addHist(ctx, histEntry{Time: time.Now(), Host: "b.org"}); err != nil {
		t.Fatal(err)
	}
	bad := &upstash{url: srv.URL, token: "fel", hc: srv.Client()}
	if err := bad.addBlock(ctx, "x.org"); err == nil {
		t.Fatal("fel token ska ge fel")
	}
}

func TestOrderIPs(t *testing.T) {
	in := []net.IP{net.ParseIP("2606:4700::1"), net.ParseIP("1.2.3.4"), net.ParseIP("1.2.3.4"), net.ParseIP("5.6.7.8"), net.ParseIP("2606:4700::2")}
	out := orderIPs(in)
	if len(out) != 4 || out[0].String() != "1.2.3.4" || out[1].String() != "5.6.7.8" || out[2].To4() != nil || out[3].To4() != nil {
		t.Fatalf("IPv4 ska komma först utan dubbletter: %v", out)
	}
	only6 := orderIPs([]net.IP{net.ParseIP("2606:4700::1")})
	if len(only6) != 1 || only6[0].To4() != nil {
		t.Fatal("endast IPv6 ska användas om inget annat finns")
	}
}

func TestEmailAllowedWithOwnerMap(t *testing.T) {
	s := newTestServer()
	s.cfg.ownerMap = parseOwnerMap("techstage.se=saas1.com,saas2.io; annat.se=x.org")
	s.owners = map[string][]string{"admin.se": {"y.org"}}
	yes := [][2]string{{"a@techstage.se", "www.techstage.se"}, {"a@techstage.se", "app.saas1.com"}, {"a@mail.techstage.se", "saas2.io"}, {"a@admin.se", "y.org"}}
	for _, c := range yes {
		if !s.emailAllowed(c[0], c[1]) {
			t.Errorf("borde tillåtas: %v", c)
		}
	}
	no := [][2]string{{"a@techstage.se", "x.org"}, {"a@gmail.com", "saas1.com"}, {"a@annat.se", "saas1.com"}}
	for _, c := range no {
		if s.emailAllowed(c[0], c[1]) {
			t.Errorf("borde nekas: %v", c)
		}
	}
}

func TestCleanDomain(t *testing.T) {
	cases := map[string]string{
		"techstage.se":              "techstage.se",
		"@techstage.se":             "techstage.se",
		"info@Techstage.se":         "techstage.se",
		"mailto:info@techstage.se":  "techstage.se",
		"https://www.techstage.se/": "www.techstage.se",
		"  example.org:8443/path ":  "example.org",
		"Example.ORG.":              "example.org",
	}
	for in, want := range cases {
		if got := cleanDomain(in); got != want {
			t.Errorf("cleanDomain(%q)=%q, ville ha %q", in, got, want)
		}
	}
}

func TestGDPRMatch(t *testing.T) {
	s := newTestServer()
	e := histEntry{Event: "scan", Host: "www.a.org", Email: "Anna@x.se", IP: s.hashIP("1.2.3.4")}
	if !(gdprFilter{email: "anna@x.se"}).match(e, nil) {
		t.Fatal("e-post ska matcha oavsett versaler")
	}
	if !(gdprFilter{ip: "1.2.3.4"}).match(e, s.ipCandidates("1.2.3.4")) {
		t.Fatal("klartext-IP ska matcha hashad lagring")
	}
	if !(gdprFilter{host: "a.org"}).match(e, nil) || (gdprFilter{host: "b.org"}).match(e, nil) {
		t.Fatal("domänfiltret ska matcha underdomäner men inte andra domäner")
	}
	if (gdprFilter{email: "anna@x.se"}).match(histEntry{Event: "admin", Email: "anna@x.se"}, nil) {
		t.Fatal("adminloggen ska inte raderas via dataskyddsfunktionen")
	}
}

func TestUnlimitedAndPort(t *testing.T) {
	s := newTestServer()
	s.cfg.adminEmails = []string{"admin@x.se"}
	s.cfg.unlimitedEmails = []string{"vip@x.se"}
	if !s.isUnlimited("admin@x.se") || !s.isUnlimited("vip@x.se") || s.isUnlimited("anna@x.se") {
		t.Fatal("administratörer och UNLIMITED_EMAILS ska vara undantagna, andra inte")
	}
	b := buildBOM("example.org", nil, nil, "not-supported", "", scanInfo{port: 8443})
	comps, _ := b["components"].([]obj)
	if len(comps) != 1 || comps[0]["name"] != "example.org:8443" {
		t.Fatalf("värdkomponenten ska ange porten: %v", comps)
	}
	if portOr443(0) != 443 || portOr443(8443) != 8443 {
		t.Fatal("portOr443")
	}
}

func TestVerifyChainSelfSigned(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.org"},
		DNSNames:     []string{"example.org"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if ok, reason := verifyChain("example.org", []*x509.Certificate{cert}); ok || reason != "untrusted-issuer" {
		t.Fatalf("självsignerat certifikat: ok=%v reason=%q", ok, reason)
	}
	if ok, reason := verifyChain("annan.org", []*x509.Certificate{cert}); ok || reason != "hostname-mismatch" {
		t.Fatalf("fel värdnamn: ok=%v reason=%q", ok, reason)
	}
	if ok, reason := verifyChain("example.org", nil); ok || reason != "no-certificate" {
		t.Fatal("tom kedja")
	}
	b := buildBOM("example.org", nil, nil, "not-supported", "", scanInfo{trust: "false", trustErr: "untrusted-issuer"})
	comps, _ := b["components"].([]obj)
	props, _ := comps[0]["properties"].([]obj)
	found := false
	for _, p := range props {
		if p["name"] == "cbom-scan:cert-error" && p["value"] == "untrusted-issuer" {
			found = true
		}
	}
	if !found {
		t.Fatal("cert-error saknas i CBOM")
	}
}

func TestAdminOnlyFailuresCount(t *testing.T) {
	s := newTestServer()
	s.cfg.adminToken = "0123456789abcdef0123"
	req := func(tok string) *http.Request {
		r := httptest.NewRequest("GET", "/admin/api/history", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		return r
	}
	for i := 0; i < 200; i++ {
		if _, ok := s.adminOK(httptest.NewRecorder(), req(s.cfg.adminToken)); !ok {
			t.Fatalf("lyckade anrop ska inte räknas mot gränsen (anrop %d)", i)
		}
	}
	for i := 0; i < 30; i++ {
		s.adminOK(httptest.NewRecorder(), req("fel"))
	}
	rec := httptest.NewRecorder()
	if _, ok := s.adminOK(rec, req(s.cfg.adminToken)); ok || rec.Code != http.StatusTooManyRequests {
		t.Fatal("efter 30 misslyckade försök ska IP-adressen spärras en stund")
	}
}

// Testvektorer från RFC 6238, bilaga B (SHA1, nyckeln "12345678901234567890"), de sex sista siffrorna.
func TestTOTPRFC6238(t *testing.T) {
	key := []byte("12345678901234567890")
	for _, v := range []struct {
		unix int64
		want uint32
	}{{59, 287082}, {1111111109, 81804}, {1111111111, 50471}, {1234567890, 5924}, {2000000000, 279037}, {20000000000, 353130}} {
		if got := totpValue(key, uint64(v.unix/totpStep)); got != v.want {
			t.Fatalf("tid %d: fick %06d, väntade %06d", v.unix, got, v.want)
		}
	}
}

func TestTOTPCheckAndReplay(t *testing.T) {
	s := newTestServer()
	key := []byte("12345678901234567890")
	s.cfg.adminTOTP = map[string][]byte{"admin@x.se": key}
	now := time.Unix(1234567890, 0)
	code := fmt.Sprintf("%06d", totpValue(key, uint64(now.Unix()/totpStep)))
	if s.checkTOTP("annan@x.se", code, now) {
		t.Fatal("en adress utan nyckel ska inte godtas")
	}
	if s.checkTOTP("admin@x.se", "000000", now) && code != "000000" {
		t.Fatal("fel kod ska inte godtas")
	}
	if !s.checkTOTP("admin@x.se", code[:3]+" "+code[3:], now) {
		t.Fatal("rätt kod (med mellanslag) ska godtas")
	}
	if s.checkTOTP("admin@x.se", code, now) {
		t.Fatal("samma kod får inte användas två gånger")
	}
	later := now.Add(30 * time.Second)
	if !s.checkTOTP("admin@x.se", fmt.Sprintf("%06d", totpValue(key, uint64(later.Unix()/totpStep))), later) {
		t.Fatal("nästa kod ska godtas")
	}
	old := fmt.Sprintf("%06d", totpValue(key, uint64(now.Unix()/totpStep-5)))
	if s.checkTOTP("admin@x.se", old, later) {
		t.Fatal("en gammal kod ska inte godtas")
	}
}

func TestParseTOTPConfig(t *testing.T) {
	m, err := parseTOTPConfig(" Admin@X.se : GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ ")
	if err != nil || string(m["admin@x.se"]) != "12345678901234567890" {
		t.Fatalf("giltig post: %v %q", err, m["admin@x.se"])
	}
	for _, bad := range []string{"utan-kolon", "admin@x.se:inte*base32", "admin@x.se:JBSWY3DPEHPK3PXP", "a@x.se:GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ,a@x.se:GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"} {
		if _, err := parseTOTPConfig(bad); err == nil {
			t.Fatalf("ska avvisas: %q", bad)
		}
	}
	if m, err := parseTOTPConfig(""); err != nil || len(m) != 0 {
		t.Fatal("tomt värde ska ge ingen TOTP")
	}
}

func adminPost(s *server, h http.HandlerFunc, path, token string, body any) (int, map[string]any) {
	b, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", "http://example.org"+path, bytes.NewReader(b))
	r.Header.Set("Origin", "http://example.org")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h(rec, r)
	out := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestAdminConfirmRequiresTOTP(t *testing.T) {
	s := newTestServer()
	key := []byte("12345678901234567890")
	s.cfg.adminEmails = []string{"admin@x.se"}
	s.cfg.adminTOTP = map[string][]byte{"admin@x.se": key}
	s.cfg.adminMFA = true
	newPending := func(id string) {
		s.pend[id] = &pending{email: "admin@x.se", admin: true, codeMAC: s.mac("code:" + id + ":123456"), exp: time.Now().Add(time.Minute)}
	}
	confirm := func(id, code, totp string) (int, map[string]any) {
		return adminPost(s, s.handleAdminLoginConfirm, "/admin/api/login/confirm", "", map[string]string{"id": id, "code": code, "totp": totp})
	}
	newPending("a")
	if c, j := confirm("a", "123456", ""); c != http.StatusOK || j["need_totp"] != true {
		t.Fatalf("rätt e-postkod utan appkod ska be om appkoden: %d %v", c, j)
	}
	if c, _ := confirm("a", "123456", "000000"); c != http.StatusBadRequest {
		t.Fatalf("fel kod från appen: %d", c)
	}
	good := fmt.Sprintf("%06d", totpValue(key, uint64(time.Now().Unix()/totpStep)))
	if c, _ := confirm("a", "654321", good); c != http.StatusBadRequest {
		t.Fatalf("fel e-postkod: %d", c)
	}
	if c, j := confirm("a", "123456", good); c != http.StatusOK || j["token"] == nil {
		t.Fatalf("båda koderna rätt: %d %v", c, j)
	}
	newPending("b")
	if c, _ := confirm("b", "123456", good); c != http.StatusBadRequest {
		t.Fatalf("återanvänd kod från appen ska avvisas: %d", c)
	}
}

func TestMFAEnrollment(t *testing.T) {
	s := newTestServer()
	s.cfg.adminEmails = []string{"admin@x.se", "kollega@x.se"}
	s.cfg.adminMFA = true
	s.pend["a"] = &pending{email: "admin@x.se", admin: true, codeMAC: s.mac("code:a:123456"), exp: time.Now().Add(time.Minute)}
	c, j := adminPost(s, s.handleAdminLoginConfirm, "/admin/api/login/confirm", "", map[string]string{"id": "a", "code": "123456"})
	if c != http.StatusOK || j["enroll"] != true {
		t.Fatalf("första inloggningen ska leda till registrering: %d %v", c, j)
	}
	enrollTok, _ := j["token"].(string)
	// Registreringssessionen ger inte tillgång till admin.
	r := httptest.NewRequest("GET", "/admin/api/history", nil)
	r.Header.Set("Authorization", "Bearer "+enrollTok)
	if _, ok := s.adminOK(httptest.NewRecorder(), r); ok {
		t.Fatal("registreringssessionen ska inte ge tillgång till admin")
	}
	c, j = adminPost(s, s.handleMFASetup, "/admin/api/mfa/setup", enrollTok, map[string]string{})
	uri, _ := j["uri"].(string)
	secret, _ := j["secret"].(string)
	if c != http.StatusOK || len(secret) != 32 || !strings.HasPrefix(uri, "otpauth://totp/CBOM-analys:admin@x.se?secret="+secret) {
		t.Fatalf("setup: %d %v", c, j)
	}
	key, _ := decodeTOTPKey(secret)
	if c, _ := adminPost(s, s.handleMFAActivate, "/admin/api/mfa/activate", enrollTok, map[string]string{"totp": "000000"}); c != http.StatusBadRequest {
		t.Fatalf("fel kod vid aktivering: %d", c)
	}
	code := fmt.Sprintf("%06d", totpValue(key, uint64(time.Now().Unix()/totpStep)))
	c, j = adminPost(s, s.handleMFAActivate, "/admin/api/mfa/activate", enrollTok, map[string]string{"totp": code})
	full, _ := j["token"].(string)
	if c != http.StatusOK || full == "" {
		t.Fatalf("aktivering: %d %v", c, j)
	}
	if c, _ := adminPost(s, s.handleMFASetup, "/admin/api/mfa/setup", enrollTok, map[string]string{}); c != http.StatusForbidden {
		t.Fatalf("en registreringssession ska inte kunna byta en registrerad app: %d", c)
	}
	// Nästa inloggning kräver appen.
	s.pend["b"] = &pending{email: "admin@x.se", admin: true, codeMAC: s.mac("code:b:123456"), exp: time.Now().Add(time.Minute)}
	if _, j := adminPost(s, s.handleAdminLoginConfirm, "/admin/api/login/confirm", "", map[string]string{"id": "b", "code": "123456"}); j["need_totp"] != true {
		t.Fatalf("efter registrering ska appkoden krävas: %v", j)
	}
	// Status och nollställning.
	r = httptest.NewRequest("GET", "/admin/api/mfa", nil)
	r.Header.Set("Authorization", "Bearer "+full)
	rec := httptest.NewRecorder()
	s.handleAdminMFA(rec, r)
	if !strings.Contains(rec.Body.String(), `{"email":"admin@x.se","status":"app"}`) || !strings.Contains(rec.Body.String(), `{"email":"kollega@x.se","status":"none"}`) {
		t.Fatalf("status: %s", rec.Body.String())
	}
	if c, _ := adminPost(s, s.handleAdminMFA, "/admin/api/mfa", full, map[string]string{"email": "admin@x.se"}); c != http.StatusOK {
		t.Fatalf("nollställning: %d", c)
	}
	if _, has := s.totpKey("admin@x.se"); has {
		t.Fatal("nyckeln ska vara borttagen")
	}
}

func TestMFASealBindsEmail(t *testing.T) {
	s := newTestServer()
	key := []byte("12345678901234567890")
	v := s.sealMFA("admin@x.se", key)
	if strings.Contains(v, "GEZDGNBV") || !strings.HasPrefix(v, "v1:") {
		t.Fatal("nyckeln ska vara krypterad")
	}
	if got, err := s.openMFA("admin@x.se", v); err != nil || string(got) != string(key) {
		t.Fatalf("dekryptering: %v", err)
	}
	if _, err := s.openMFA("annan@x.se", v); err == nil {
		t.Fatal("en nyckel ska inte gå att flytta till en annan adress")
	}
	s2 := newTestServer()
	s2.cfg.secret = []byte("ett-annat-hemligt-varde")
	if _, err := s2.openMFA("admin@x.se", v); err == nil {
		t.Fatal("en annan VERIFY_SECRET ska inte kunna dekryptera")
	}
}
