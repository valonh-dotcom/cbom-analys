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

type countMailer struct{ n *int }

func (m countMailer) send(ctx context.Context, to, subject, text string) error {
	*m.n++
	return nil
}

func TestAppOnlyLogin(t *testing.T) {
	s := newTestServer()
	key := []byte("12345678901234567890")
	sent := 0
	s.mail = countMailer{&sent}
	s.mailSync = true
	s.cfg.adminEmails = []string{"admin@x.se", "ny@x.se"}
	s.cfg.adminTOTP = map[string][]byte{"admin@x.se": key}
	s.cfg.adminMFA = true
	startM := func(email, method string) string {
		_, j := adminPost(s, s.handleAdminLoginStart, "/admin/api/login/start", "", map[string]string{"email": email, "method": method})
		return j["id"].(string)
	}
	start := func(email string) string { return startM(email, "app") }
	confirm := func(id, code string) (int, map[string]any) {
		return adminPost(s, s.handleAdminLoginConfirm, "/admin/api/login/confirm", "", map[string]string{"id": id, "code": code})
	}
	id := start("admin@x.se")
	if sent != 0 {
		t.Fatal("med registrerad app ska inget mejl skickas")
	}
	if c, _ := confirm(id, "000000"); c != http.StatusBadRequest {
		t.Fatalf("fel kod: %d", c)
	}
	good := fmt.Sprintf("%06d", totpValue(key, uint64(time.Now().Unix()/totpStep)))
	if c, j := confirm(id, good); c != http.StatusOK || j["token"] == nil {
		t.Fatalf("koden från appen ska räcka: %d %v", c, j)
	}
	before := len(s.rl[s.totpFailKey("admin@x.se")])
	c, j := confirm(start("admin@x.se"), good)
	if c != http.StatusBadRequest || j["code"] != "code_used" {
		t.Fatalf("återanvänd kod ska avvisas med eget besked: %d %v", c, j)
	}
	if n := len(s.rl[s.totpFailKey("admin@x.se")]); n != before {
		t.Fatalf("återanvänd kod ska inte räknas som felförsök: %d", n)
	}
	if _, j := confirm(start("admin@x.se"), "000000"); j["code"] != "wrong_code" {
		t.Fatalf("fel kod ska ge vanligt besked: %v", j)
	}
	// En ny nyckel för samma adress har egen historik: samma tidssteg godtas för den.
	if !s.acceptTOTP("admin@x.se", []byte("abcdefghijabcdefghij"), fmt.Sprintf("%06d", totpValue([]byte("abcdefghijabcdefghij"), uint64(time.Now().Unix()/totpStep))), time.Now()) {
		t.Fatal("ny nyckel ska inte spärras av den gamla nyckelns använda kod")
	}
	// Kod från appen begärd utan registrerad app: inget mejl, och alla koder blir fel.
	id = start("ny@x.se")
	if c, _ := confirm(id, good); sent != 0 || c != http.StatusBadRequest {
		t.Fatalf("utan app ska appvägen inte fungera och inget mejl skickas: %d", c)
	}
	// E-postkod utan registrerad app: en kod skickas.
	startM("ny@x.se", "email")
	if sent != 1 {
		t.Fatal("utan app ska en e-postkod skickas")
	}
	// E-postkod med registrerad app: en reservkod skickas, och den leder bara till registrering av ny app.
	id = startM("admin@x.se", "email")
	if sent != 2 || s.pend[id] == nil {
		t.Fatal("med registrerad app ska en reservkod skickas")
	}
	// Okänd adress: samma svar, inget mejl.
	if startM("okand@x.se", "email") == "" || start("okand@x.se") == "" || sent != 2 {
		t.Fatal("okänd adress ska få samma svar men inget mejl")
	}
	// Fem fel spärrar inloggningsförsöket.
	id = start("admin@x.se")
	for i := 0; i < 5; i++ {
		confirm(id, "000000")
	}
	if c, _ := confirm(id, fmt.Sprintf("%06d", totpValue(key, uint64(time.Now().Unix()/totpStep+1)))); c != http.StatusTooManyRequests {
		t.Fatalf("efter fem fel ska försöket spärras: %d", c)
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
	// Nästa inloggning: bara koden från appen, inget mejl.
	sent := 0
	s.mail = countMailer{&sent}
	s.mailSync = true
	_, j = adminPost(s, s.handleAdminLoginStart, "/admin/api/login/start", "", map[string]string{"email": "admin@x.se", "method": "app"})
	if p := s.pend[j["id"].(string)]; p == nil || !p.totpOnly || sent != 0 {
		t.Fatal("efter registrering ska koden från appen räcka, utan mejl")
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

func TestCustomerAccounts(t *testing.T) {
	s := newTestServer()
	s.cfg.adminEmails = []string{"admin@x.se"}
	s.cfg.adminMFA = true
	s.cfg.emailPolicy = "any"
	s.cfg.mode = "email"
	s.mail = logMailer{}
	s.cfg.retentionDays = 30
	adminTok := s.signSession(session{Host: "admin", Email: "admin@x.se", Exp: time.Now().Add(time.Hour).Unix()})
	// Lägg till, med validering.
	if c, _ := adminPost(s, s.handleAdminCustomers, "/admin/api/customers", adminTok, map[string]string{"email": "inte-en-adress", "name": "Kund AB"}); c != http.StatusBadRequest {
		t.Fatalf("ogiltig adress ska avvisas: %d", c)
	}
	if c, _ := adminPost(s, s.handleAdminCustomers, "/admin/api/customers", adminTok, map[string]string{"email": "kund@kund.se", "name": "<script>"}); c != http.StatusBadRequest {
		t.Fatalf("ogiltigt namn ska avvisas: %d", c)
	}
	if c, j := adminPost(s, s.handleAdminCustomers, "/admin/api/customers", adminTok, map[string]string{"email": "Kund@Kund.se", "name": "Kund AB", "note": "Avtal 2027"}); c != http.StatusOK || len(j["items"].([]any)) != 1 {
		t.Fatalf("lägg till: %d %v", c, j)
	}
	if c, _ := adminPost(s, s.handleAdminCustomers, "/admin/api/customers", adminTok, map[string]string{"email": "kund@kund.se", "name": "Kund AB"}); c != http.StatusConflict {
		t.Fatalf("dubblett: %d", c)
	}
	// En kunds session ger inte admin.
	custTok := s.fullSession(roleCustomer, "kund@kund.se")["token"].(string)
	r := httptest.NewRequest("GET", "/admin/api/history", nil)
	r.Header.Set("Authorization", "Bearer "+custTok)
	if _, ok := s.adminOK(httptest.NewRecorder(), r); ok {
		t.Fatal("en kundsession ska inte ge tillgång till admin")
	}
	// Inloggning: e-postkod, sedan registrering av appen.
	s.pend["k"] = &pending{email: "kund@kund.se", role: roleCustomer, codeMAC: s.mac("code:k:123456"), exp: time.Now().Add(time.Minute)}
	if c, _ := adminPost(s, s.handleAdminLoginConfirm, "/admin/api/login/confirm", "", map[string]string{"id": "k", "code": "123456"}); c != http.StatusBadRequest {
		t.Fatalf("en kunds kod ska inte fungera i admininloggningen: %d", c)
	}
	c, j := adminPost(s, s.handleAccountLoginConfirm, "/api/account/login/confirm", "", map[string]string{"id": "k", "code": "123456"})
	if c != http.StatusOK || j["enroll"] != true {
		t.Fatalf("kundens första inloggning ska leda till registrering: %d %v", c, j)
	}
	enrollTok := j["token"].(string)
	_, j = adminPost(s, s.handleMFASetup, "/api/account/mfa/setup", enrollTok, map[string]string{})
	key, _ := decodeTOTPKey(j["secret"].(string))
	code := fmt.Sprintf("%06d", totpValue(key, uint64(time.Now().Unix()/totpStep)))
	c, j = adminPost(s, s.handleMFAActivate, "/api/account/mfa/activate", enrollTok, map[string]string{"totp": code})
	if c != http.StatusOK || j["name"] != "Kund AB" {
		t.Fatalf("aktivering för kund: %d %v", c, j)
	}
	ss, valid := s.checkSession(j["token"].(string), roleCustomer)
	if !valid || time.Until(time.Unix(ss.Exp, 0)) < 7*time.Hour {
		t.Fatal("kunden ska få en kundsession på 8 timmar")
	}
	// Avaktivera: inloggning och skanning nekas.
	if c, _ := adminPost(s, s.handleAdminCustomerUpdate, "/admin/api/customers/update", adminTok, map[string]any{"email": "kund@kund.se", "active": false}); c != http.StatusOK {
		t.Fatalf("avaktivera: %d", c)
	}
	if s.roleAllowed(roleCustomer, "kund@kund.se") {
		t.Fatal("ett avaktiverat konto ska inte kunna logga in")
	}
	b, _ := json.Marshal(map[string]string{"host": "example.org", "token": custTok})
	sr := httptest.NewRequest("POST", "http://example.org/api/scan", bytes.NewReader(b))
	sr.Header.Set("Origin", "http://example.org")
	rec := httptest.NewRecorder()
	s.handleScan(rec, sr)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "customer_inactive") {
		t.Fatalf("avaktiverad kund ska inte kunna skanna: %d %s", rec.Code, rec.Body.String())
	}
	// Radera: kontot och appen försvinner.
	if c, j := adminPost(s, s.handleAdminCustomerDelete, "/admin/api/customers/delete", adminTok, map[string]string{"email": "kund@kund.se"}); c != http.StatusOK || len(j["items"].([]any)) != 0 {
		t.Fatalf("radera: %d %v", c, j)
	}
	if _, has := s.totpKey("kund@kund.se"); has {
		t.Fatal("kundens app ska raderas med kontot")
	}
	// Allt finns i adminloggen.
	var acts []string
	for _, e := range s.hist {
		if e.Event == "admin" || e.Event == "customer" {
			acts = append(acts, e.Event+":"+e.Result)
		}
	}
	want := "admin:customer-add customer:login-enroll customer:mfa-enroll admin:customer-deactivate admin:customer-delete"
	if strings.Join(acts, " ") != want {
		t.Fatalf("adminloggen: %v", acts)
	}
}

func TestCustomerScanDomainPolicy(t *testing.T) {
	s := newTestServer()
	s.cfg.emailPolicy = "domain"
	s.cfg.mode = "email"
	s.customers = map[string]*customer{"kund@kund.se": {Email: "kund@kund.se", Name: "Kund AB", Active: true}}
	tok := s.signSession(session{Host: roleCustomer, Email: "kund@kund.se", Exp: time.Now().Add(time.Hour).Unix()})
	b, _ := json.Marshal(map[string]string{"host": "annan.org", "token": tok})
	r := httptest.NewRequest("POST", "http://example.org/api/scan", bytes.NewReader(b))
	r.Header.Set("Origin", "http://example.org")
	rec := httptest.NewRecorder()
	s.handleScan(rec, r)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "domain_not_allowed") {
		t.Fatalf("med EMAIL_POLICY=domain får kunden bara skanna sina domäner: %d %s", rec.Code, rec.Body.String())
	}
}

func TestOTPHardening(t *testing.T) {
	s := newTestServer()
	key := []byte("12345678901234567890")
	sent := 0
	s.mail = countMailer{&sent}
	s.mailSync = true
	s.cfg.retentionDays = 30
	s.cfg.adminEmails = []string{"admin@x.se"}
	s.cfg.adminMFA = true
	s.mfaKeys = map[string][]byte{"admin@x.se": key}
	full := s.signSession(session{Host: "admin", Email: "admin@x.se", Exp: time.Now().Add(time.Hour).Unix()})
	// Byte av telefon kräver koden från den nuvarande appen.
	if c, j := adminPost(s, s.handleMFASetup, "/admin/api/mfa/setup", full, map[string]string{}); c != http.StatusForbidden || j["code"] != "need_current_totp" {
		t.Fatalf("byte utan nuvarande kod ska nekas: %d %v", c, j)
	}
	cur := fmt.Sprintf("%06d", totpValue(key, uint64(time.Now().Unix()/totpStep)))
	if c, j := adminPost(s, s.handleMFASetup, "/admin/api/mfa/setup", full, map[string]string{"totp": cur}); c != http.StatusOK || j["secret"] == nil {
		t.Fatalf("byte med nuvarande kod: %d %v", c, j)
	}
	// Fel kod: larm efter 5, spärr efter 10, även för rätt kod.
	sent = 0
	r := httptest.NewRequest("POST", "/", nil)
	for i := 0; i < totpLockAfter; i++ {
		s.totpFailed(r, roleAdmin, "admin@x.se")
	}
	if sent != 2 {
		t.Fatalf("ett larm och ett spärrmeddelande ska skickas: %d", sent)
	}
	if !s.totpLocked("admin@x.se") {
		t.Fatal("kontot ska vara spärrat")
	}
	s.pend["x"] = &pending{email: "admin@x.se", admin: true, role: roleAdmin, totpOnly: true, exp: time.Now().Add(time.Minute)}
	next := fmt.Sprintf("%06d", totpValue(key, uint64(time.Now().Unix()/totpStep+1)))
	if c, _ := adminPost(s, s.handleAdminLoginConfirm, "/admin/api/login/confirm", "", map[string]string{"id": "x", "code": next}); c != http.StatusBadRequest {
		t.Fatalf("ett spärrat konto ska inte kunna logga in med appen: %d", c)
	}
	var acts []string
	for _, e := range s.hist {
		acts = append(acts, e.Result)
	}
	if strings.Join(acts, ",") != "mfa-failures,mfa-locked" {
		t.Fatalf("adminloggen: %v", acts)
	}
	// Okänd adress räknas inte (inga larm till adresser som inte finns).
	sent = 0
	for i := 0; i < totpLockAfter; i++ {
		s.totpFailed(r, roleAdmin, "okand@x.se")
	}
	if sent != 0 {
		t.Fatal("okända adresser ska inte få larm")
	}
}

func TestEmailRecoveryNewPhone(t *testing.T) {
	s := newTestServer()
	old := []byte("12345678901234567890")
	var to []string
	s.mail = recMailer{&to}
	s.mailSync = true
	s.cfg.retentionDays = 30
	s.cfg.adminEmails = []string{"admin@x.se", "kollega@x.se"}
	s.cfg.adminMFA = true
	s.mfaKeys = map[string][]byte{"admin@x.se": old}
	s.pend["r"] = &pending{email: "admin@x.se", admin: true, role: roleAdmin, codeMAC: s.mac("code:r:123456"), exp: time.Now().Add(time.Minute)}
	c, j := adminPost(s, s.handleAdminLoginConfirm, "/admin/api/login/confirm", "", map[string]string{"id": "r", "code": "123456"})
	if c != http.StatusOK || j["enroll"] != true || j["replace"] != true {
		t.Fatalf("reservkod ska leda till registrering av ny telefon: %d %v", c, j)
	}
	tok := j["token"].(string)
	r := httptest.NewRequest("GET", "/admin/api/history", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	if _, ok := s.adminOK(httptest.NewRecorder(), r); ok {
		t.Fatal("reservkoden ska inte ge tillgång till admin förrän ny app är aktiverad")
	}
	_, j = adminPost(s, s.handleMFASetup, "/admin/api/mfa/setup", tok, map[string]string{})
	nk, _ := decodeTOTPKey(j["secret"].(string))
	to = nil
	c, j = adminPost(s, s.handleMFAActivate, "/admin/api/mfa/activate", tok, map[string]string{"totp": fmt.Sprintf("%06d", totpValue(nk, uint64(time.Now().Unix()/totpStep)))})
	if c != http.StatusOK || j["token"] == nil {
		t.Fatalf("aktivering av ny telefon: %d %v", c, j)
	}
	if k, _ := s.totpKey("admin@x.se"); string(k) == string(old) {
		t.Fatal("den gamla appen ska sluta fungera")
	}
	if strings.Join(to, ",") != "admin@x.se,kollega@x.se" {
		t.Fatalf("ägaren och övriga administratörer ska larmas: %v", to)
	}
	if s.hist[len(s.hist)-1].Result != "mfa-recover" {
		t.Fatalf("adminloggen: %v", s.hist[len(s.hist)-1].Result)
	}
}

func TestCustomerEmailRecovery(t *testing.T) {
	s := newTestServer()
	var to []string
	s.mail = recMailer{&to}
	s.mailSync = true
	s.cfg.retentionDays = 30
	s.cfg.adminEmails = []string{"admin@x.se"}
	s.cfg.adminMFA = true
	s.cfg.emailPolicy = "any"
	s.cfg.mode = "email"
	adminTok := s.signSession(session{Host: "admin", Email: "admin@x.se", Exp: time.Now().Add(time.Hour).Unix()})
	if c, _ := adminPost(s, s.handleAdminCustomers, "/admin/api/customers", adminTok, map[string]string{"email": "kund@kund.se", "name": "Kund AB"}); c != http.StatusOK {
		t.Fatalf("lägg till kund: %d", c)
	}
	old := []byte("12345678901234567890")
	s.mfaKeys = map[string][]byte{"kund@kund.se": old}
	s.pend["k"] = &pending{email: "kund@kund.se", role: roleCustomer, codeMAC: s.mac("code:k:123456"), exp: time.Now().Add(time.Minute)}
	c, j := adminPost(s, s.handleAccountLoginConfirm, "/api/account/login/confirm", "", map[string]string{"id": "k", "code": "123456"})
	if c != http.StatusOK || j["enroll"] != true || j["replace"] != true {
		t.Fatalf("kundens reservkod ska leda till ny telefon: %d %v", c, j)
	}
	tok := j["token"].(string)
	_, j = adminPost(s, s.handleMFASetup, "/api/account/mfa/setup", tok, map[string]string{})
	nk, _ := decodeTOTPKey(j["secret"].(string))
	to = nil
	c, j = adminPost(s, s.handleMFAActivate, "/api/account/mfa/activate", tok, map[string]string{"totp": fmt.Sprintf("%06d", totpValue(nk, uint64(time.Now().Unix()/totpStep)))})
	if c != http.StatusOK || j["token"] == nil {
		t.Fatalf("aktivering: %d %v", c, j)
	}
	if k, _ := s.totpKey("kund@kund.se"); string(k) == string(old) {
		t.Fatal("kundens gamla app ska sluta fungera")
	}
	if strings.Join(to, ",") != "kund@kund.se" {
		t.Fatalf("bara kunden ska få mejl: %v", to)
	}
	if s.hist[len(s.hist)-1].Result != "mfa-recover" {
		t.Fatalf("adminloggen: %v", s.hist[len(s.hist)-1].Result)
	}
}

type recMailer struct{ to *[]string }

func (m recMailer) send(ctx context.Context, to, subject, text string) error {
	*m.to = append(*m.to, to)
	return nil
}
