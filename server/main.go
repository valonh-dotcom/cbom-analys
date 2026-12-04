//go:debug tls3des=1
//go:debug tlsrsakex=1
//go:debug tlssha1=1
//go:debug x509negativeserial=1

// cbom-server: webbserver som serverar webbsidan och skannar TLS-konfiguration
// för publika webbplatser. Resultatet är en CBOM i CycloneDX 1.6.
//
// Skyddsåtgärder: ägarverifiering via DNS, blockering av interna adresser,
// hastighetsgränser, spärrlista och minimal loggning. Se README.md.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web
var webFS embed.FS

type obj = map[string]any

// ---------------------------------------------------------------------------
// Konfiguration
// ---------------------------------------------------------------------------

type config struct {
	addr          string
	mode          string // "verified" (DNS-verifiering krävs) eller "open"
	secret        []byte
	trustHeader   string
	perIPHour     int
	hostCooldown  time.Duration
	maxConcurrent int
	dailyCap      int
	blocklistFile string
	blocklist     []string
	logHosts      bool
	contact       string
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func parseList(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == ';'
	})
}

func loadConfig() config {
	c := config{
		addr:          os.Getenv("ADDR"),
		mode:          env("MODE", "verified"),
		secret:        []byte(os.Getenv("VERIFY_SECRET")),
		trustHeader:   os.Getenv("TRUST_PROXY_HEADER"),
		perIPHour:     envInt("RATE_PER_IP_HOUR", 10),
		hostCooldown:  time.Duration(envInt("HOST_COOLDOWN_MIN", 10)) * time.Minute,
		maxConcurrent: envInt("MAX_CONCURRENT", 4),
		dailyCap:      envInt("DAILY_CAP", 2000),
		blocklistFile: os.Getenv("BLOCKLIST_FILE"),
		blocklist:     parseList(os.Getenv("BLOCKLIST")),
		logHosts:      env("LOG_HOSTS", "true") == "true",
		contact:       os.Getenv("CONTACT"),
	}
	if c.addr == "" {
		// Render och liknande plattformar anger porten i PORT.
		if p := os.Getenv("PORT"); p != "" {
			c.addr = ":" + p
		} else {
			c.addr = ":8080"
		}
	}
	if c.mode != "verified" && c.mode != "open" {
		log.Fatal("MODE måste vara verified eller open")
	}
	if len(c.secret) < 16 {
		log.Fatal("VERIFY_SECRET måste vara satt (minst 16 tecken)")
	}
	return c
}

// ---------------------------------------------------------------------------
// Värdnamn, adresser och skydd mot SSRF
// ---------------------------------------------------------------------------

var hostRe = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)

var badSuffixes = []string{".local", ".localhost", ".internal", ".lan", ".home", ".corp", ".intranet", ".arpa", ".onion", ".test", ".invalid"}

func normalizeHost(in string) (string, bool) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(in)), ".")
	if h == "" || len(h) > 253 || !hostRe.MatchString(h) {
		return "", false
	}
	for _, suf := range badSuffixes {
		if strings.HasSuffix(h, suf) {
			return "", false
		}
	}
	return h, true
}

var blockedNets = func() []*net.IPNet {
	cidrs := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "64:ff9b::/96", "100::/64", "2001::/32", "2001:db8::/32",
		"2002::/16", "fc00::/7", "fe80::/10", "ff00::/8",
	}
	var out []*net.IPNet
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, n := range blockedNets {
		if n.Contains(ip) {
			return false
		}
	}
	return ip.IsGlobalUnicast()
}

var errBlockedIP = errors.New("blockerad adress")

// pickPublicIP slår upp värdnamnet och nekar om NÅGON adress är icke-publik.
// Skanningen ansluter sedan till just den returnerade adressen (skydd mot DNS-rebinding).
func pickPublicIP(ctx context.Context, host string) (net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, errors.New("uppslagning misslyckades")
	}
	var chosen net.IP
	for _, a := range addrs {
		if !isPublicIP(a.IP) {
			return nil, errBlockedIP
		}
		if chosen == nil || (chosen.To4() == nil && a.IP.To4() != nil) {
			chosen = a.IP
		}
	}
	return chosen, nil
}

// ---------------------------------------------------------------------------
// Server, verifiering och hastighetsgränser
// ---------------------------------------------------------------------------

type server struct {
	cfg   config
	sem   chan struct{}
	mu    sync.Mutex
	ips   map[string][]time.Time
	scans map[string][]time.Time
	hosts map[string]time.Time
	day   string
	dayN  int
}

func (s *server) mac(msg string) string {
	m := hmac.New(sha256.New, s.cfg.secret)
	m.Write([]byte(msg))
	return hex.EncodeToString(m.Sum(nil))
}

func (s *server) token(name string) string { return s.mac("cbom-verify:" + name)[:32] }
func (s *server) hashIP(ip string) string  { return s.mac("ip:" + ip)[:12] }

func (s *server) clientIP(r *http.Request) string {
	raw := ""
	if h := s.cfg.trustHeader; h != "" {
		v := strings.TrimSpace(r.Header.Get(h))
		if strings.EqualFold(h, "X-Forwarded-For") && v != "" {
			parts := strings.Split(v, ",")
			v = strings.TrimSpace(parts[len(parts)-1])
		}
		raw = v
	}
	if raw == "" {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		raw = host
	}
	ip := net.ParseIP(raw)
	if ip == nil {
		return raw
	}
	if ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String()
	}
	return ip.String()
}

func recent(ts []time.Time, d time.Duration) []time.Time {
	cut := time.Now().Add(-d)
	out := ts[:0]
	for _, t := range ts {
		if t.After(cut) {
			out = append(out, t)
		}
	}
	return out
}

func (s *server) allowRequest(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ips[ip] = recent(s.ips[ip], time.Hour)
	if len(s.ips[ip]) >= 60 {
		return false
	}
	s.ips[ip] = append(s.ips[ip], time.Now())
	if len(s.ips) > 50000 {
		for k, v := range s.ips {
			if len(recent(v, time.Hour)) == 0 {
				delete(s.ips, k)
			}
		}
	}
	return true
}

func (s *server) allowScan(ip, hostKey string) (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	today := now.UTC().Format("2006-01-02")
	if s.day != today {
		s.day = today
		s.dayN = 0
	}
	if s.dayN >= s.cfg.dailyCap {
		return false, "Tjänsten har nått dagens gräns. Försök igen i morgon."
	}
	s.scans[ip] = recent(s.scans[ip], time.Hour)
	if len(s.scans[ip]) >= s.cfg.perIPHour {
		return false, "För många skanningar från din adress. Försök igen om en stund."
	}
	if last, ok := s.hosts[hostKey]; ok && now.Sub(last) < s.cfg.hostCooldown {
		mins := int((s.cfg.hostCooldown-now.Sub(last)).Minutes()) + 1
		return false, fmt.Sprintf("Webbplatsen skannades nyss. Försök igen om %d minuter.", mins)
	}
	s.scans[ip] = append(s.scans[ip], now)
	s.hosts[hostKey] = now
	s.dayN++
	if len(s.hosts) > 20000 {
		for k, t := range s.hosts {
			if now.Sub(t) > s.cfg.hostCooldown {
				delete(s.hosts, k)
			}
		}
	}
	return true, ""
}

func (s *server) blocked(host string) bool {
	for _, e := range s.cfg.blocklist {
		if host == e || strings.HasSuffix(host, "."+e) {
			return true
		}
	}
	if s.cfg.blocklistFile == "" {
		return false
	}
	data, err := os.ReadFile(s.cfg.blocklistFile)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		e := strings.ToLower(strings.TrimSpace(line))
		if e == "" {
			continue
		}
		if host == e || strings.HasSuffix(host, "."+e) {
			return true
		}
	}
	return false
}

// verified kontrollerar att ägaren lagt in en TXT-post _cbom-verify.<domän>
// för värdnamnet eller någon av dess föräldradomäner (minst två led).
func (s *server) verified(ctx context.Context, host string) bool {
	labels := strings.Split(host, ".")
	for i := 0; len(labels)-i >= 2; i++ {
		name := strings.Join(labels[i:], ".")
		want := "cbom-verify=" + s.token(name)
		txts, err := net.DefaultResolver.LookupTXT(ctx, "_cbom-verify."+name)
		if err != nil {
			continue
		}
		for _, t := range txts {
			if hmac.Equal([]byte(strings.TrimSpace(t)), []byte(want)) {
				return true
			}
		}
	}
	return false
}

func (s *server) challengeInfo(host string) obj {
	info := obj{
		"error":        "Ägaren behöver bekräfta att skanning är tillåten med en DNS-post.",
		"code":         "verification_required",
		"record_name":  "_cbom-verify." + host,
		"record_type":  "TXT",
		"record_value": "cbom-verify=" + s.token(host),
	}
	labels := strings.Split(host, ".")
	if len(labels) > 2 {
		parent := strings.Join(labels[1:], ".")
		info["parent_record_name"] = "_cbom-verify." + parent
		info["parent_record_value"] = "cbom-verify=" + s.token(parent)
	}
	return info
}

// ---------------------------------------------------------------------------
// TLS-skanning
// ---------------------------------------------------------------------------

type scanner struct {
	host string
	ip   net.IP
}

func (sc *scanner) handshake(ctx context.Context, cfg *tls.Config) (tls.ConnectionState, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(sc.ip.String(), "443"))
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	c := tls.Client(conn, cfg)
	hctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := c.HandshakeContext(hctx); err != nil {
		return tls.ConnectionState{}, err
	}
	return c.ConnectionState(), nil
}

func pause(ctx context.Context) {
	select {
	case <-ctx.Done():
	case <-time.After(150 * time.Millisecond):
	}
}

func legacySuiteIDs() []uint16 {
	var ids []uint16
	add := func(list []*tls.CipherSuite) {
		for _, s := range list {
			for _, v := range s.SupportedVersions {
				if v <= tls.VersionTLS12 {
					ids = append(ids, s.ID)
					break
				}
			}
		}
	}
	add(tls.CipherSuites())
	add(tls.InsecureCipherSuites())
	return ids
}

func groupName(id tls.CurveID) string {
	switch id {
	case tls.CurveP256:
		return "secp256r1"
	case tls.CurveP384:
		return "secp384r1"
	case tls.CurveP521:
		return "secp521r1"
	case tls.X25519:
		return "x25519"
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case 4587: // SecP256r1MLKEM768 (numeriskt id, konstanten finns inte i alla Go-versioner)
		return "SecP256r1MLKEM768"
	case 4589: // SecP384r1MLKEM1024
		return "SecP384r1MLKEM1024"
	}
	return "id-" + strconv.Itoa(int(id))
}

var refRe = regexp.MustCompile(`[^A-Za-z0-9_.:\-]`)

func prop(n, v string) obj { return obj{"name": n, "value": v} }

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

type protoRes struct {
	v      string
	legacy bool
	suites []string
}

func (sc *scanner) run(ctx context.Context) obj {
	host := sc.host
	versions := []struct {
		id uint16
		v  string
	}{{tls.VersionTLS13, "1.3"}, {tls.VersionTLS12, "1.2"}, {tls.VersionTLS11, "1.1"}, {tls.VersionTLS10, "1.0"}}

	var protos []protoRes
	var leaf *x509.Certificate
	group := ""
	hasTLS13 := false

	for _, ver := range versions {
		if ctx.Err() != nil {
			break
		}
		cfg := &tls.Config{ServerName: host, MinVersion: ver.id, MaxVersion: ver.id, InsecureSkipVerify: true}
		if ver.id <= tls.VersionTLS12 {
			cfg.CipherSuites = legacySuiteIDs()
		}
		cs, err := sc.handshake(ctx, cfg)
		pause(ctx)
		if err != nil {
			continue
		}
		if leaf == nil && len(cs.PeerCertificates) > 0 {
			leaf = cs.PeerCertificates[0]
		}
		name := tls.CipherSuiteName(cs.CipherSuite)
		suites := []string{name}
		if ver.id == tls.VersionTLS13 {
			hasTLS13 = true
			group = groupName(cs.CurveID)
		}
		if ver.id == tls.VersionTLS12 {
			seen := map[string]bool{name: true}
			for _, id := range legacySuiteIDs() {
				if ctx.Err() != nil {
					break
				}
				c2 := &tls.Config{ServerName: host, MinVersion: ver.id, MaxVersion: ver.id, InsecureSkipVerify: true, CipherSuites: []uint16{id}}
				cs2, err := sc.handshake(ctx, c2)
				pause(ctx)
				if err != nil {
					continue
				}
				n := tls.CipherSuiteName(cs2.CipherSuite)
				if !seen[n] {
					seen[n] = true
					suites = append(suites, n)
				}
			}
		}
		protos = append(protos, protoRes{v: ver.v, legacy: ver.id < tls.VersionTLS12, suites: suites})
	}

	pqc := "not-supported"
	if hasTLS13 && ctx.Err() == nil {
		cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
		if cs, err := sc.handshake(ctx, cfg); err == nil && cs.CurveID == tls.X25519MLKEM768 {
			pqc = "supported"
		}
	}

	return buildBOM(host, protos, leaf, pqc, group)
}

func buildBOM(host string, protos []protoRes, leaf *x509.Certificate, pqc, group string) obj {
	hostRef := "host/" + refRe.ReplaceAllString(host+"-443", "_")
	comps := []obj{}
	deps := []string{}
	seenRef := map[string]bool{}

	addAlgo := func(name, prim string, extra obj, qv bool, oid string) string {
		ref := "crypto/algorithm/" + refRe.ReplaceAllString(name, "_")
		if !seenRef[ref] {
			seenRef[ref] = true
			ap := obj{"primitive": prim}
			for k, v := range extra {
				ap[k] = v
			}
			cp := obj{"assetType": "algorithm", "algorithmProperties": ap}
			if oid != "" {
				cp["oid"] = oid
			}
			comps = append(comps, obj{
				"type": "cryptographic-asset", "bom-ref": ref, "name": name, "cryptoProperties": cp,
				"properties": []obj{prop("cbom-scan:quantum-vulnerable", strconv.FormatBool(qv))},
			})
		}
		return ref
	}

	versionList := []string{}
	legacy := false
	for _, p := range protos {
		versionList = append(versionList, p.v)
		if p.legacy {
			legacy = true
		}
		ref := "crypto/protocol/" + refRe.ReplaceAllString(host+"-443-tls"+p.v, "_")
		suites := []obj{}
		for _, n := range p.suites {
			suites = append(suites, obj{"name": n})
		}
		comps = append(comps, obj{
			"type": "cryptographic-asset", "bom-ref": ref, "name": "TLS " + p.v + " on " + host + ":443",
			"cryptoProperties": obj{"assetType": "protocol", "protocolProperties": obj{"type": "tls", "version": p.v, "cipherSuites": suites}},
			"properties":       []obj{prop("cbom-scan:deprecated", strconv.FormatBool(p.legacy))},
		})
		deps = append(deps, ref)
	}

	if leaf != nil {
		fp := sha256.Sum256(leaf.Raw)
		id := hex.EncodeToString(fp[:])[:40]
		sigRef := addAlgo(leaf.SignatureAlgorithm.String(), "signature", nil,
			leaf.SignatureAlgorithm != x509.UnknownSignatureAlgorithm, "")
		var pkRef string
		bits := 0
		switch pub := leaf.PublicKey.(type) {
		case *rsa.PublicKey:
			bits = pub.N.BitLen()
			pkRef = addAlgo(fmt.Sprintf("RSA-%d", bits), "pke", obj{"parameterSetIdentifier": strconv.Itoa(bits)}, true, "1.2.840.113549.1.1.1")
		case *ecdsa.PublicKey:
			bits = pub.Curve.Params().BitSize
			cn := pub.Curve.Params().Name
			pkRef = addAlgo("ECDSA-"+cn, "signature", obj{"curve": cn}, true, "1.2.840.10045.2.1")
		case ed25519.PublicKey:
			bits = 256
			pkRef = addAlgo("Ed25519", "signature", obj{"curve": "edwards25519"}, true, "1.3.101.112")
		default:
			pkRef = addAlgo(leaf.PublicKeyAlgorithm.String(), "unknown", nil, false, "")
		}
		keyRef := "crypto/key/" + id
		keyProps := obj{"type": "public-key", "algorithmRef": pkRef}
		if bits > 0 {
			keyProps["size"] = bits
		}
		comps = append(comps, obj{
			"type": "cryptographic-asset", "bom-ref": keyRef, "name": "Public key",
			"cryptoProperties": obj{"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": keyProps},
		})
		certRef := "crypto/certificate/" + id
		name := leaf.Subject.String()
		if name == "" {
			name = id
		}
		const tf = "2006-01-02T15:04:05Z"
		comps = append(comps, obj{
			"type": "cryptographic-asset", "bom-ref": certRef, "name": name,
			"cryptoProperties": obj{"assetType": "certificate", "certificateProperties": obj{
				"subjectName": leaf.Subject.String(), "issuerName": leaf.Issuer.String(),
				"notValidBefore": leaf.NotBefore.UTC().Format(tf), "notValidAfter": leaf.NotAfter.UTC().Format(tf),
				"signatureAlgorithmRef": sigRef, "subjectPublicKeyRef": keyRef, "certificateFormat": "X.509",
			}},
		})
		deps = append(deps, certRef, keyRef, sigRef, pkRef)
	}

	if pqc == "supported" {
		deps = append(deps,
			addAlgo("ML-KEM-768", "kem", obj{"parameterSetIdentifier": "768", "nistQuantumSecurityLevel": 3}, false, "2.16.840.1.101.3.4.4.2"),
			addAlgo("X25519", "key-agree", obj{"curve": "x25519"}, true, "1.3.101.110"))
	}

	hostProps := []obj{
		prop("cbom-scan:tls-versions", strings.Join(versionList, ",")),
		prop("cbom-scan:legacy-tls", strconv.FormatBool(legacy)),
		prop("cbom-scan:pqc-hybrid-kex", pqc),
	}
	if group != "" {
		hostProps = append(hostProps, prop("cbom-scan:negotiated-group", group))
	}
	comps = append(comps, obj{"type": "application", "bom-ref": hostRef, "name": host + ":443", "properties": hostProps})

	return obj{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": "urn:uuid:" + newUUID(),
		"version":      1,
		"metadata": obj{
			"timestamp": time.Now().UTC().Format("2006-01-02T15:04:05Z"),
			"tools":     obj{"components": []obj{{"type": "application", "name": "cbom-server", "version": "0.2.0"}}},
		},
		"components":   comps,
		"dependencies": []obj{{"ref": hostRef, "dependsOn": deps}},
		"compositions": []obj{{"aggregate": "incomplete", "assemblies": []string{hostRef}}},
	}
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, c, msg string) {
	writeJSON(w, code, obj{"error": msg, "code": c})
}

func sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	u, err := url.Parse(o)
	return err == nil && u.Host == r.Host
}

func (s *server) handleScan(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	ip := s.clientIP(r)
	ipHash := s.hashIP(ip)
	logf := func(host, result string) {
		if !s.cfg.logHosts && host != "-" {
			host = "(dold)"
		}
		log.Printf("ip=%s host=%s result=%s ms=%d", ipHash, host, result, time.Since(start).Milliseconds())
	}

	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method", "Använd POST.")
		return
	}
	if !sameOrigin(r) {
		writeErr(w, http.StatusForbidden, "origin", "Otillåtet ursprung.")
		return
	}
	if !s.allowRequest(ipHash) {
		logf("-", "rate_limited")
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "För många anrop. Försök igen senare.")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var body struct {
		Host string `json:"host"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "Ogiltig begäran.")
		return
	}
	host, ok := normalizeHost(body.Host)
	if !ok {
		logf("-", "invalid_host")
		writeErr(w, http.StatusBadRequest, "invalid_host", "Ange ett publikt värdnamn, till exempel example.org. IP-adresser och interna namn tillåts inte.")
		return
	}
	if s.blocked(host) {
		logf(host, "blocked")
		writeErr(w, http.StatusForbidden, "blocked", "Ägaren till webbplatsen har begärt att den inte ska skannas av tjänsten.")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 75*time.Second)
	defer cancel()

	if s.cfg.mode == "verified" {
		vctx, vcancel := context.WithTimeout(ctx, 10*time.Second)
		ok := s.verified(vctx, host)
		vcancel()
		if !ok {
			logf(host, "verification_required")
			writeJSON(w, http.StatusForbidden, s.challengeInfo(host))
			return
		}
	}

	hk := s.mac("host:" + host)[:16]
	if allowed, msg := s.allowScan(ipHash, hk); !allowed {
		logf(host, "rate_limited")
		writeErr(w, http.StatusTooManyRequests, "rate_limited", msg)
		return
	}

	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		logf(host, "busy")
		writeErr(w, http.StatusServiceUnavailable, "busy", "Tjänsten är upptagen. Försök igen om en liten stund.")
		return
	}

	rctx, rcancel := context.WithTimeout(ctx, 10*time.Second)
	target, err := pickPublicIP(rctx, host)
	rcancel()
	if err != nil {
		code, msg := "lookup_failed", "Värdnamnet kunde inte slås upp."
		if errors.Is(err, errBlockedIP) {
			code, msg = "blocked_ip", "Värdnamnet pekar på en adress som inte är publik och kan inte skannas."
		}
		logf(host, code)
		writeErr(w, http.StatusBadRequest, code, msg)
		return
	}

	sc := &scanner{host: host, ip: target}
	bom := sc.run(ctx)
	logf(host, "ok")
	writeJSON(w, http.StatusOK, bom)
}

func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func main() {
	cfg := loadConfig()
	s := &server{
		cfg:   cfg,
		sem:   make(chan struct{}, cfg.maxConcurrent),
		ips:   map[string][]time.Time{},
		scans: map[string][]time.Time{},
		hosts: map[string]time.Time{},
	}
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, obj{"mode": cfg.mode})
	})
	mux.HandleFunc("/api/scan", s.handleScan)
	if os.Getenv("ENABLE_WHOAMI") == "true" {
		// Hjälp vid driftsättning: visar vilken klient-IP servern ser. Stäng av när du verifierat.
		mux.HandleFunc("/api/whoami", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, obj{"client_ip": s.clientIP(r), "proxy_header": cfg.trustHeader})
		})
	}
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("/.well-known/security.txt", func(w http.ResponseWriter, r *http.Request) {
		if cfg.contact == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "Contact: mailto:%s\nExpires: %s\nPreferred-Languages: sv, en\n",
			cfg.contact, time.Now().AddDate(1, 0, 0).UTC().Format(time.RFC3339))
	})
	mux.Handle("/", http.FileServer(http.FS(sub)))

	srv := &http.Server{
		Addr:              cfg.addr,
		Handler:           secure(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      100 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("cbom-server lyssnar på %s (läge: %s)", cfg.addr, cfg.mode)
	log.Fatal(srv.ListenAndServe())
}
