//go:debug tlssha1=1
//go:debug x509negativeserial=1

// cbom-server: webbserver som serverar webbsidan och skannar TLS-konfiguration
// för publika webbplatser. Resultatet är en CBOM i CycloneDX 1.6.
//
// Skyddsåtgärder: ägarverifiering via DNS, blockering av interna adresser,
// hastighetsgränser, spärrlista och minimal loggning. Se README.md.
package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

//go:embed web
var webFS embed.FS

type obj = map[string]any

// ---------------------------------------------------------------------------
// Konfiguration
// ---------------------------------------------------------------------------

type config struct {
	addr            string
	mode            string // "verified" (DNS-verifiering krävs) eller "open"
	secret          []byte
	trustHeader     string
	perIPHour       int
	hostCooldown    time.Duration
	maxConcurrent   int
	dailyCap        int
	blocklistFile   string
	blocklist       []string
	logHosts        bool
	contact         string
	emailPolicy     string
	mailProvider    string
	brevoKey        string
	mailFrom        string
	mailFromName    string
	mailDailyCap    int
	logIdentity     bool
	logIPPlain      bool
	historyFile     string
	retentionDays   int
	adminToken      string
	adminEmails     []string
	upstashURL      string
	upstashToken    string
	ownerMap        map[string][]string
	unlimitedEmails []string
	adminTOTP       map[string][]byte // e-post -> hemlig nyckel för autentiseringsappen (fast, från miljön)
	adminMFA        bool              // tvåstegsverifiering krävs; administratörer utan nyckel registrerar appen själva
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
		addr:            os.Getenv("ADDR"),
		mode:            env("MODE", "email"),
		secret:          []byte(os.Getenv("VERIFY_SECRET")),
		trustHeader:     os.Getenv("TRUST_PROXY_HEADER"),
		perIPHour:       envInt("RATE_PER_IP_HOUR", 10),
		hostCooldown:    time.Duration(envInt("HOST_COOLDOWN_MIN", 10)) * time.Minute,
		maxConcurrent:   envInt("MAX_CONCURRENT", 4),
		dailyCap:        envInt("DAILY_CAP", 2000),
		blocklistFile:   os.Getenv("BLOCKLIST_FILE"),
		blocklist:       parseList(os.Getenv("BLOCKLIST")),
		logHosts:        env("LOG_HOSTS", "false") == "true",
		contact:         os.Getenv("CONTACT"),
		emailPolicy:     env("EMAIL_POLICY", "domain"),
		mailProvider:    os.Getenv("MAIL_PROVIDER"),
		brevoKey:        os.Getenv("BREVO_API_KEY"),
		mailFrom:        os.Getenv("MAIL_FROM"),
		mailFromName:    env("MAIL_FROM_NAME", "CBOM-analys"),
		mailDailyCap:    envInt("MAIL_DAILY_CAP", 200),
		logIdentity:     env("LOG_IDENTITY", "true") == "true",
		logIPPlain:      env("LOG_IP", "plain") == "plain",
		historyFile:     os.Getenv("HISTORY_FILE"),
		retentionDays:   envInt("RETENTION_DAYS", 30),
		adminToken:      os.Getenv("ADMIN_TOKEN"),
		adminEmails:     parseList(os.Getenv("ADMIN_EMAILS")),
		upstashURL:      strings.TrimRight(os.Getenv("UPSTASH_REDIS_REST_URL"), "/"),
		upstashToken:    os.Getenv("UPSTASH_REDIS_REST_TOKEN"),
		ownerMap:        parseOwnerMap(os.Getenv("OWNER_MAP")),
		unlimitedEmails: parseList(os.Getenv("UNLIMITED_EMAILS")),
	}
	totp, err := parseTOTPConfig(os.Getenv("ADMIN_TOTP"))
	if err != nil {
		log.Fatalf("ADMIN_TOTP: %v", err)
	}
	c.adminTOTP = totp
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ADMIN_MFA"))) {
	case "", "off", "false", "nej":
	case "required", "on", "true", "ja":
		c.adminMFA = true
	default:
		log.Fatal("ADMIN_MFA måste vara required eller off")
	}
	if len(c.adminTOTP) > 0 {
		c.adminMFA = true
	}
	if c.addr == "" {
		// Render och liknande plattformar anger porten i PORT.
		if p := os.Getenv("PORT"); p != "" {
			c.addr = ":" + p
		} else {
			c.addr = ":8080"
		}
	}
	if c.mode == "verified" {
		c.mode = "email" // äldre namn
	}
	if c.mode != "email" && c.mode != "open" {
		log.Fatal("MODE måste vara email eller open")
	}
	if (c.upstashURL == "") != (c.upstashToken == "") {
		log.Fatal("UPSTASH_REDIS_REST_URL och UPSTASH_REDIS_REST_TOKEN måste sättas tillsammans")
	}
	if c.upstashURL != "" && !strings.HasPrefix(c.upstashURL, "https://") {
		log.Fatal("UPSTASH_REDIS_REST_URL måste börja med https://")
	}
	for _, e := range c.unlimitedEmails {
		if !strings.Contains(e, "@") {
			log.Fatalf("UNLIMITED_EMAILS innehåller en ogiltig adress: %q", e)
		}
	}
	for _, e := range c.adminEmails {
		if !strings.Contains(e, "@") {
			log.Fatalf("ADMIN_EMAILS innehåller en ogiltig adress: %q", e)
		}
	}
	if c.adminToken != "" && len(c.adminToken) < 20 {
		log.Fatal("ADMIN_TOKEN måste vara minst 20 tecken")
	}
	if len(c.adminTOTP) > 0 {
		for e := range c.adminTOTP {
			if !hasStr(c.adminEmails, e) {
				// Ignoreras i stället för att stoppa tjänsten; adressen kan inte logga in ändå.
				log.Println("VARNING: ADMIN_TOTP innehåller en adress som inte finns i ADMIN_EMAILS; posten ignoreras")
				delete(c.adminTOTP, e)
			}
		}
	}
	if c.adminMFA {
		if c.adminToken != "" {
			// En token kan inte kombineras med en autentiseringsapp, så den stängs av.
			log.Println("ADMIN_TOKEN ignoreras eftersom tvåstegsverifiering är påslagen")
			c.adminToken = ""
		}
	}
	switch strings.ToLower(strings.TrimSpace(c.emailPolicy)) {
	case "domain", "":
		c.emailPolicy = "domain"
	case "all", "alla", "any":
		c.emailPolicy = "any" // ingen koppling mellan e-postadress och domän krävs
	default:
		log.Fatal("EMAIL_POLICY måste vara domain eller all (alla)")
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

// cleanDomain tar emot det användare råkar skriva (adress, URL, @domän) och returnerar domänen.
func cleanDomain(in string) string {
	s := strings.ToLower(strings.TrimSpace(in))
	s = strings.TrimPrefix(s, "mailto:")
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	return strings.Trim(s, ". ")
}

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
		"198.51.100.0/24", "203.0.113.0/24", "192.88.99.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "fec0::/10", "2001::/32", "2001:db8::/32",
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
func pickPublicIPs(ctx context.Context, host string) ([]net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, errors.New("uppslagning misslyckades")
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if !isPublicIP(a.IP) {
			return nil, errBlockedIP
		}
		ips = append(ips, a.IP)
	}
	return orderIPs(ips), nil
}

// orderIPs lägger IPv4-adresser först och IPv6-adresser sist, utan dubbletter.
func orderIPs(in []net.IP) []net.IP {
	var v4, v6 []net.IP
	seen := map[string]bool{}
	for _, ip := range in {
		k := ip.String()
		if seen[k] {
			continue
		}
		seen[k] = true
		if ip.To4() != nil {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	return append(v4, v6...)
}

// ---------------------------------------------------------------------------
// Server, verifiering och hastighetsgränser
// ---------------------------------------------------------------------------

type server struct {
	cfg       config
	mail      mailer
	sem       chan struct{}
	mu        sync.Mutex
	ips       map[string][]time.Time
	scans     map[string][]time.Time
	hosts     map[string]time.Time
	rl        map[string][]time.Time
	pend      map[string]*pending
	day       string
	dayN      int
	mailDay   string
	mailN     int
	hist      []histEntry
	dyn       []string
	db        *upstash
	owners    map[string][]string
	totpOK    map[string]int64       // senast godkända tidssteg per administratör (skydd mot återanvända koder)
	mfaKeys   map[string][]byte      // nycklar som administratörer har registrerat själva
	mfaPend   map[string]*mfaPending // påbörjade registreringar
	customers map[string]*customer   // kundkonton med obegränsade skanningar
	mailSync  bool                   // skicka e-post direkt i stället för i bakgrunden (tester)
	besaid    *besaidOIDC            // inloggning för administratörer med BesaID via OIDC, /admin.html (nil = av)
	besaidRP  *besaidRP              // inloggning med BesaID direkt mot RP-API:t, /admin2.html (nil = av)
}

func (s *server) mac(msg string) string {
	m := hmac.New(sha256.New, s.cfg.secret)
	m.Write([]byte(msg))
	return hex.EncodeToString(m.Sum(nil))
}

func (s *server) hashIP(ip string) string { return s.mac("ip:" + ip)[:12] }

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
		mins := int((s.cfg.hostCooldown - now.Sub(last)).Minutes()) + 1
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
	s.mu.Lock()
	dyn := append([]string(nil), s.dyn...)
	s.mu.Unlock()
	for _, e := range dyn {
		if host == e || strings.HasSuffix(host, "."+e) {
			return true
		}
	}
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

// ---------------------------------------------------------------------------
// E-postverifiering
// ---------------------------------------------------------------------------
//
// Användaren anger namn och e-postadress och får en engångskod. Efter bekräftad kod
// får användaren en signerad sessionstoken (30 minuter) för just det värdnamnet.
// Det här bevisar att användaren kontrollerar e-postadressen. Med EMAIL_POLICY=domain
// måste adressen dessutom tillhöra webbplatsens domän, vilket är ett starkare ägarbevis.

type pending struct {
	name     string
	email    string
	host     string
	codeMAC  string
	exp      time.Time
	attempts int
	admin    bool
	role     string // "admin" eller "customer" (admin=true betyder admin)
	totpOnly bool   // appen är registrerad: koden från appen räcker, inget mejl skickas
}

type session struct {
	Host  string `json:"h"`
	Email string `json:"e"`
	Name  string `json:"n"`
	Exp   int64  `json:"x"`
}

type mailer interface {
	send(ctx context.Context, to, subject, text string) error
}

// logMailer skriver bara mejlet i loggen. Endast för test.
type logMailer struct{}

func (logMailer) send(_ context.Context, to, subject, text string) error {
	log.Printf("E-POST (testläge, skickas inte) till=%s ämne=%q text=%q", to, subject, text)
	return nil
}

// brevoMailer skickar via Brevos HTTPS-API (SMTP är blockerat på Renders gratisplan).
type brevoMailer struct {
	apiKey   string
	from     string
	fromName string
}

func (b brevoMailer) send(ctx context.Context, to, subject, text string) error {
	payload, err := json.Marshal(obj{
		"sender":      obj{"name": b.fromName, "email": b.from},
		"to":          []obj{{"email": to}},
		"subject":     subject,
		"textContent": text,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.brevo.com/v3/smtp/email", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("api-key", b.apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	detail, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("e-postleverantören svarade %d: %s", resp.StatusCode, strings.TrimSpace(string(detail)))
	}
	return nil
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func newCode() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	n := (uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) % 1000000
	return fmt.Sprintf("%06d", n)
}

// cleanName tillåter bara bokstäver, mellanslag, bindestreck, apostrof och punkt,
// så att fältet inte kan användas för att skriva egen text i våra utskick.
func cleanName(in string) (string, bool) {
	n := strings.Join(strings.Fields(in), " ")
	if c := utf8.RuneCountInString(n); c < 2 || c > 100 {
		return "", false
	}
	for _, r := range n {
		if !(unicode.IsLetter(r) || r == ' ' || r == '-' || r == '\'' || r == '.') {
			return "", false
		}
	}
	return n, true
}

func cleanEmail(in string) (string, bool) {
	e := strings.ToLower(strings.TrimSpace(in))
	if e == "" || len(e) > 254 || strings.ContainsAny(e, " <>\",;") {
		return "", false
	}
	a, err := mail.ParseAddress(e)
	if err != nil || a.Address != e {
		return "", false
	}
	at := strings.LastIndex(e, "@")
	if at < 1 || !strings.Contains(e[at+1:], ".") {
		return "", false
	}
	return e, true
}

// emailMatchesHost: adressens domän ska vara värdnamnet själv eller en föräldradomän (minst två led).
func emailMatchesHost(email, host string) bool {
	at := strings.LastIndex(email, "@")
	if at < 0 {
		return false
	}
	d := email[at+1:]
	if !strings.Contains(d, ".") {
		return false
	}
	return host == d || strings.HasSuffix(host, "."+d)
}

func (s *server) allowN(key string, limit int, window time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rl[key] = recent(s.rl[key], window)
	if len(s.rl[key]) >= limit {
		return false
	}
	s.rl[key] = append(s.rl[key], time.Now())
	if len(s.rl) > 50000 {
		for k, v := range s.rl {
			if len(recent(v, time.Hour)) == 0 {
				delete(s.rl, k)
			}
		}
	}
	return true
}

// refund ger tillbaka ett försök när e-postutskicket misslyckades av skäl som användaren inte rår över.
func (s *server) refund(keys ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range keys {
		if n := len(s.rl[k]); n > 0 {
			s.rl[k] = s.rl[k][:n-1]
		}
	}
	if s.mailN > 0 {
		s.mailN--
	}
}

func (s *server) allowMailToday() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	today := time.Now().UTC().Format("2006-01-02")
	if s.mailDay != today {
		s.mailDay = today
		s.mailN = 0
	}
	if s.mailN >= s.cfg.mailDailyCap {
		return false
	}
	s.mailN++
	return true
}

func (s *server) signSession(ss session) string {
	raw, _ := json.Marshal(ss)
	p := base64.RawURLEncoding.EncodeToString(raw)
	return p + "." + s.mac("session:"+p)
}

func (s *server) checkSession(tok, host string) (session, bool) {
	var ss session
	i := strings.LastIndex(tok, ".")
	if i < 1 {
		return ss, false
	}
	p, sig := tok[:i], tok[i+1:]
	if !hmac.Equal([]byte(sig), []byte(s.mac("session:"+p))) {
		return ss, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(p)
	if err != nil || json.Unmarshal(raw, &ss) != nil {
		return session{}, false
	}
	if ss.Host != host || time.Now().Unix() > ss.Exp {
		return session{}, false
	}
	return ss, true
}

// ---------------------------------------------------------------------------
// Historik och administration
// ---------------------------------------------------------------------------

type histEntry struct {
	Time   time.Time `json:"time"`
	Event  string    `json:"event"`
	Host   string    `json:"host"`
	Email  string    `json:"email,omitempty"`
	Name   string    `json:"name,omitempty"`
	IP     string    `json:"ip"`
	Result string    `json:"result"`
}

// pruneLocked tar bort poster som är äldre än lagringstiden. Anropas med s.mu låst.
func (s *server) pruneLocked() {
	cut := time.Now().AddDate(0, 0, -s.cfg.retentionDays)
	i := 0
	for i < len(s.hist) && s.hist[i].Time.Before(cut) {
		i++
	}
	s.hist = s.hist[i:]
	if len(s.hist) > 100000 {
		s.hist = s.hist[len(s.hist)-100000:]
	}
}

func (s *server) record(e histEntry) {
	if s.db != nil {
		go s.persistHist(e)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hist = append(s.hist, e)
	s.pruneLocked()
	if s.cfg.historyFile == "" {
		return
	}
	f, err := os.OpenFile(s.cfg.historyFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("kunde inte skriva historik: %v", err)
		return
	}
	defer f.Close()
	if b, err := json.Marshal(e); err == nil {
		_, _ = f.Write(append(b, '\n'))
	}
}

func (s *server) loadHistory() {
	if s.db != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		entries, err := s.db.loadHist(ctx, 20000)
		if err != nil {
			log.Printf("kunde inte läsa historik från Upstash: %v", err)
			return
		}
		s.mu.Lock()
		s.hist = entries
		s.pruneLocked()
		s.mu.Unlock()
		return
	}
	if s.cfg.historyFile == "" {
		return
	}
	data, err := os.ReadFile(s.cfg.historyFile)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e histEntry
		if json.Unmarshal([]byte(line), &e) == nil {
			s.hist = append(s.hist, e)
		}
	}
	s.rewriteHistory()
}

// rewriteHistory rensar gamla poster ur minnet och skriver om filen utan dem.
func (s *server) rewriteHistory() {
	s.mu.Lock()
	s.pruneLocked()
	entries := append([]histEntry(nil), s.hist...)
	s.mu.Unlock()
	if s.db != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := s.db.pruneHist(ctx, time.Now().AddDate(0, 0, -s.cfg.retentionDays)); err != nil {
			log.Printf("kunde inte rensa historik i Upstash: %v", err)
		}
	}
	if s.cfg.historyFile == "" {
		return
	}
	var buf bytes.Buffer
	for _, e := range entries {
		if b, err := json.Marshal(e); err == nil {
			buf.Write(b)
			buf.WriteByte('\n')
		}
	}
	tmp := s.cfg.historyFile + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err == nil {
		_ = os.Rename(tmp, s.cfg.historyFile)
	}
}

func (s *server) cooldownLeft(hostKey string) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if last, ok := s.hosts[hostKey]; ok {
		if d := s.cfg.hostCooldown - time.Since(last); d > 0 {
			return d
		}
	}
	return 0
}

// isUnlimited: administratörer och adresser i UNLIMITED_EMAILS slipper hastighetsgränser och e-posttak.
func (s *server) isUnlimited(email string) bool {
	return s.isAdminEmail(email) || hasStr(s.cfg.unlimitedEmails, email)
}

func (s *server) isAdminEmail(email string) bool {
	for _, a := range s.cfg.adminEmails {
		if a == email {
			return true
		}
	}
	return false
}

// adminOK godkänner antingen den äldre ADMIN_TOKEN eller en inloggningssession för en adress i ADMIN_EMAILS.
// Returnerar vem som är inloggad ("token" eller e-postadressen).
func (s *server) adminOK(w http.ResponseWriter, r *http.Request) (string, bool) {
	// Bara misslyckade försök räknas, så att en inloggad administratör inte låses ute av vanlig användning.
	failKey := "adminfail:" + s.hashIP(s.clientIP(r))
	s.mu.Lock()
	s.rl[failKey] = recent(s.rl[failKey], time.Hour)
	tooMany := len(s.rl[failKey]) >= 30
	s.mu.Unlock()
	if tooMany {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "För många misslyckade försök. Försök igen senare.")
		return "", false
	}
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if got != "" {
		if s.cfg.adminToken != "" && hmac.Equal([]byte(s.mac("admin:"+got)), []byte(s.mac("admin:"+s.cfg.adminToken))) {
			return "token", true
		}
		if ss, ok := s.checkSession(got, "admin"); ok && s.isAdminEmail(ss.Email) {
			return ss.Email, true
		}
	}
	s.mu.Lock()
	s.rl[failKey] = append(s.rl[failKey], time.Now())
	s.mu.Unlock()
	writeErr(w, http.StatusUnauthorized, "unauthorized", "Inte inloggad, eller sessionen har gått ut.")
	return "", false
}

func (s *server) ipLabel(r *http.Request) string {
	ip := s.clientIP(r)
	if s.cfg.logIPPlain {
		return ip
	}
	return s.hashIP(ip)
}

// adminEntry bygger en loggpost för en adminåtgärd.
func (s *server) adminEntry(r *http.Request, who, detail, action string) histEntry {
	return histEntry{Time: time.Now().UTC(), Event: "admin", Host: detail, Email: who, IP: s.ipLabel(r), Result: action}
}

// ---------------------------------------------------------------------------
// Autentiseringsapp (TOTP enligt RFC 6238: HMAC-SHA1, 6 siffror, 30 sekunder),
// samma inställningar som Google Authenticator och Microsoft Authenticator använder.
// ---------------------------------------------------------------------------

const (
	totpStep     = 30
	totpMinBytes = 20 // 160 bitar, som RFC 4226 rekommenderar (32 tecken i base32)
)

// parseTOTPConfig läser ADMIN_TOTP på formen "namn@foretag.se:BASE32,annan@foretag.se:BASE32".
// Felmeddelanden innehåller aldrig själva nyckeln.
func parseTOTPConfig(v string) (map[string][]byte, error) {
	// Felmeddelanden anger postens nummer, aldrig e-postadressen eller nyckeln (loggen får inte innehålla dem).
	out := map[string][]byte{}
	n := 0
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n++
		i := strings.LastIndex(part, ":")
		if i <= 0 {
			return nil, fmt.Errorf("post %d ska ha formen e-post:nyckel", n)
		}
		email := strings.ToLower(strings.TrimSpace(part[:i]))
		if !strings.Contains(email, "@") {
			return nil, fmt.Errorf("post %d ska börja med en e-postadress", n)
		}
		key, err := decodeTOTPKey(part[i+1:])
		if err != nil {
			return nil, fmt.Errorf("nyckeln i post %d är inte giltig base32", n)
		}
		if len(key) < totpMinBytes {
			return nil, fmt.Errorf("nyckeln i post %d är för kort: minst %d byte (%d tecken i base32) krävs", n, totpMinBytes, (totpMinBytes*8+4)/5)
		}
		if _, dup := out[email]; dup {
			return nil, fmt.Errorf("post %d har samma e-postadress som en tidigare post", n)
		}
		out[email] = key
	}
	return out, nil
}

// decodeTOTPKey tål mellanslag, bindestreck, gemener och utfyllnad med =.
func decodeTOTPKey(s string) ([]byte, error) {
	s = strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(strings.TrimSpace(s)))
	if s == "" {
		return nil, errors.New("tom")
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
}

// totpValue räknar ut koden för ett tidssteg (RFC 4226, avsnitt 5.3).
func totpValue(key []byte, counter uint64) uint32 {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return (binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff) % 1000000
}

// checkTOTP godtar koden för nuvarande tidssteg och ett steg före eller efter (klockor går olika).
// En kod som redan har använts, eller en äldre, godtas inte.
func (s *server) checkTOTP(email, code string, now time.Time) bool {
	key, ok := s.totpKey(email)
	if !ok {
		return false
	}
	return s.acceptTOTP(email, key, code, now)
}

// totpKey ger administratörens nyckel: först den fasta i ADMIN_TOTP, annars den registrerade.
func (s *server) totpKey(email string) ([]byte, bool) {
	if k, ok := s.cfg.adminTOTP[email]; ok {
		return k, true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.mfaKeys[email]
	return k, ok
}

// matchTOTP returnerar tidssteget som koden hör till, eller -1.
func matchTOTP(key []byte, code string, now time.Time) int64 {
	code = strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(code))
	if len(code) != 6 {
		return -1
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return -1
		}
	}
	step := now.Unix() / totpStep
	match := int64(-1)
	for d := int64(-1); d <= 1; d++ {
		want := fmt.Sprintf("%06d", totpValue(key, uint64(step+d)))
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			match = step + d
		}
	}
	return match
}

// acceptTOTP godtar en kod för nyckeln om den inte redan har använts. Varje kod gäller
// en gång (RFC 6238 avsnitt 5.2): den som ser koden över axeln eller fångar den kan inte
// logga in med den. Senaste godkända tidssteg sparas per adress och nyckel, så att en ny
// telefon kan aktiveras inom samma 30 sekunder som den gamla användes.
func (s *server) acceptTOTP(email string, key []byte, code string, now time.Time) bool {
	match := matchTOTP(key, code, now)
	if match < 0 {
		return false
	}
	id := totpUseKey(email, key)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.totpOK == nil {
		s.totpOK = map[string]int64{}
	}
	if match <= s.totpOK[id] {
		return false
	}
	s.totpOK[id] = match
	return true
}

// totpReused säger om koden är rätt men redan använd (eller äldre än den senast använda),
// till exempel när samma kod först används på datorn och sedan i mobilen.
func (s *server) totpReused(email string, key []byte, code string, now time.Time) bool {
	match := matchTOTP(key, code, now)
	if match < 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return match <= s.totpOK[totpUseKey(email, key)]
}

func totpUseKey(email string, key []byte) string {
	h := sha256.Sum256(key)
	return email + "|" + hex.EncodeToString(h[:8])
}

const msgCodeUsed = "Koden har redan använts. Varje kod från appen gäller bara en gång. Vänta tills appen visar en ny kod (högst 30 sekunder) och ange den."

// ---------------------------------------------------------------------------
// Registrering av autentiseringsapp. Första inloggningen sker med e-postkod; därefter
// skannar administratören en QR-kod och bekräftar med en kod från appen. Nycklarna sparas
// krypterade (AES-256-GCM, nyckel härledd från VERIFY_SECRET) i Upstash.
// ---------------------------------------------------------------------------

const mfaKey = "cbom:mfa"

type mfaPending struct {
	key      []byte
	exp      time.Time
	attempts int
}

func (s *server) mfaAEAD() cipher.AEAD {
	m := hmac.New(sha256.New, s.cfg.secret)
	m.Write([]byte("cbom-mfa-key-v1"))
	block, _ := aes.NewCipher(m.Sum(nil))
	aead, _ := cipher.NewGCM(block)
	return aead
}

func (s *server) sealMFA(email string, key []byte) string {
	a := s.mfaAEAD()
	nonce := make([]byte, a.NonceSize())
	_, _ = rand.Read(nonce)
	return "v1:" + base64.RawStdEncoding.EncodeToString(a.Seal(nonce, nonce, key, []byte(email)))
}

func (s *server) openMFA(email, v string) ([]byte, error) {
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(v, "v1:"))
	a := s.mfaAEAD()
	if err != nil || !strings.HasPrefix(v, "v1:") || len(raw) < a.NonceSize() {
		return nil, errors.New("ogiltigt format")
	}
	return a.Open(nil, raw[:a.NonceSize()], raw[a.NonceSize():], []byte(email))
}

func (s *server) loadMFA() {
	if s.db == nil || !s.cfg.adminMFA {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := s.db.do(ctx, "HGETALL", mfaKey)
	if err != nil {
		log.Printf("kunde inte läsa nycklar för autentiseringsappen från Upstash: %v", err)
		return
	}
	var flat []string
	if err := json.Unmarshal(res, &flat); err != nil {
		log.Printf("kunde inte läsa nycklar för autentiseringsappen: %v", err)
		return
	}
	keys := map[string][]byte{}
	bad := 0
	for i := 0; i+1 < len(flat); i += 2 {
		k, err := s.openMFA(flat[i], flat[i+1])
		if err != nil {
			bad++ // till exempel om VERIFY_SECRET har bytts
			continue
		}
		keys[flat[i]] = k
	}
	if bad > 0 {
		log.Printf("VARNING: %d nyckel/nycklar för autentiseringsappen kunde inte dekrypteras; de administratörerna får registrera appen igen", bad)
	}
	s.mu.Lock()
	s.mfaKeys = keys
	s.mu.Unlock()
}

func (s *server) mfaStorage() string {
	if s.db != nil {
		return "upstash"
	}
	return "memory"
}

// mfaAuth godtar en registreringssession (direkt efter e-postinloggning) eller en inloggad session,
// för administratörer och kunder.
// kind är "enroll" (första registreringen), "recover" (ny telefon efter inloggning med reservkod) eller "full".
func (s *server) mfaAuth(w http.ResponseWriter, r *http.Request) (email, role, kind string, ok bool) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method", "Använd POST.")
		return "", "", "", false
	}
	if !sameOrigin(r) {
		writeErr(w, http.StatusForbidden, "origin", "Otillåtet ursprung.")
		return "", "", "", false
	}
	if !s.cfg.adminMFA {
		writeErr(w, http.StatusBadRequest, "mfa_off", "Tvåstegsverifiering är inte påslagen (ADMIN_MFA).")
		return "", "", "", false
	}
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	for _, role := range []string{roleAdmin, roleCustomer} {
		for _, kind := range []string{"enroll", "recover"} {
			if ss, valid := s.checkSession(got, role+"-"+kind); valid && s.roleAllowed(role, ss.Email) {
				return ss.Email, role, kind, true
			}
		}
		if ss, valid := s.checkSession(got, role); valid && s.roleAllowed(role, ss.Email) {
			return ss.Email, role, "full", true
		}
	}
	writeErr(w, http.StatusUnauthorized, "unauthorized", "Inte inloggad, eller sessionen har gått ut.")
	return "", "", "", false
}

func (s *server) handleMFASetup(w http.ResponseWriter, r *http.Request) {
	email, role, kind, ok := s.mfaAuth(w, r)
	if !ok {
		return
	}
	if _, fixed := s.cfg.adminTOTP[email]; fixed {
		writeErr(w, http.StatusBadRequest, "mfa_env", "Din nyckel kommer från ADMIN_TOTP i Render. Ändra den där.")
		return
	}
	if _, has := s.totpKey(email); has && kind != "recover" {
		if kind != "full" {
			writeErr(w, http.StatusForbidden, "mfa_exists", "Appen är redan registrerad. Logga in med koden från appen.")
			return
		}
		// Byte av telefon: kräver koden från den nuvarande appen, så att en kapad session
		// inte räcker för att byta till en egen app.
		r.Body = http.MaxBytesReader(w, r.Body, 512)
		var cur struct {
			TOTP string `json:"totp"`
		}
		_ = json.NewDecoder(r.Body).Decode(&cur)
		now := time.Now()
		if s.totpLocked(email) || !s.checkTOTP(email, cur.TOTP, now) {
			if key, has := s.totpKey(email); has && !s.totpLocked(email) && s.totpReused(email, key, cur.TOTP, now) {
				writeErr(w, http.StatusForbidden, "code_used", msgCodeUsed)
				return
			}
			if strings.TrimSpace(cur.TOTP) != "" {
				s.totpFailed(r, role, email)
			}
			writeErr(w, http.StatusForbidden, "need_current_totp", "Ange koden från den app du använder i dag för att byta telefon.")
			return
		}
	}
	if !s.allowN("mfasetup:"+s.mac("email:" + email)[:16], 10, time.Hour) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "För många försök. Försök igen senare.")
		return
	}
	key := make([]byte, totpMinBytes)
	if _, err := rand.Read(key); err != nil {
		writeErr(w, http.StatusInternalServerError, "error", "Kunde inte skapa nyckel.")
		return
	}
	s.mu.Lock()
	if s.mfaPend == nil {
		s.mfaPend = map[string]*mfaPending{}
	}
	s.mfaPend[email] = &mfaPending{key: key, exp: time.Now().Add(10 * time.Minute)}
	s.mu.Unlock()
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(key)
	label := url.PathEscape("CBOM-analys:" + email)
	uri := "otpauth://totp/" + label + "?secret=" + secret + "&issuer=CBOM-analys&algorithm=SHA1&digits=6&period=30"
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, obj{"uri": uri, "secret": secret, "account": "CBOM-analys (" + email + ")", "storage": s.mfaStorage()})
}

func (s *server) handleMFAActivate(w http.ResponseWriter, r *http.Request) {
	email, role, kind, ok := s.mfaAuth(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512)
	var body struct {
		TOTP string `json:"totp"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "Ogiltig begäran.")
		return
	}
	s.mu.Lock()
	p := s.mfaPend[email]
	if p == nil || time.Now().After(p.exp) {
		s.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "mfa_expired", "Registreringen har gått ut. Börja om.")
		return
	}
	p.attempts++
	if p.attempts > 5 {
		delete(s.mfaPend, email)
		s.mu.Unlock()
		writeErr(w, http.StatusTooManyRequests, "too_many_attempts", "För många felaktiga försök. Börja om registreringen.")
		return
	}
	key := p.key
	s.mu.Unlock()
	if now := time.Now(); !s.acceptTOTP(email, key, body.TOTP, now) {
		if s.totpReused(email, key, body.TOTP, now) {
			writeErr(w, http.StatusBadRequest, "code_used", msgCodeUsed)
			return
		}
		writeErr(w, http.StatusBadRequest, "wrong_totp", "Fel kod. Kontrollera att telefonens klocka går rätt och ange koden som appen visar just nu.")
		return
	}
	if s.db != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		_, err := s.db.do(ctx, "HSET", mfaKey, email, s.sealMFA(email, key))
		cancel()
		if err != nil {
			log.Printf("kunde inte spara nyckel för autentiseringsappen i Upstash: %v", err)
			writeErr(w, http.StatusServiceUnavailable, "storage", "Kunde inte spara registreringen. Försök igen.")
			return
		}
	}
	s.mu.Lock()
	if s.mfaKeys == nil {
		s.mfaKeys = map[string][]byte{}
	}
	_, replaced := s.mfaKeys[email]
	s.mfaKeys[email] = key
	delete(s.mfaPend, email)
	s.mu.Unlock()
	switch {
	case kind == "recover":
		// Ny telefon via reservkod på e-post: e-posten har räckt för att byta app, så både
		// kontots ägare och övriga administratörer får veta det.
		s.record(s.roleEntry(r, role, email, "", "mfa-recover"))
		s.mfaNotice(email, "En ny autentiseringsapp har registrerats med en reservkod via e-post, och den tidigare appen fungerar inte längre")
		if role == roleAdmin {
			s.notifyAdmins(email, "Administratör har bytt autentiseringsapp med reservkod", fmt.Sprintf("Administratören %s har loggat in med en reservkod via e-post och registrerat en ny autentiseringsapp på CBOM-analys (%s UTC).\n\nOm det inte stämmer: nollställ personens app under Tvåstegsverifiering i admin och ta bort personen ur ADMIN_EMAILS tills ni har pratat.\n", email, time.Now().UTC().Format("2006-01-02 15:04")))
		}
	case replaced:
		s.record(s.roleEntry(r, role, email, "", "mfa-replace"))
		s.mfaNotice(email, "En ny autentiseringsapp har registrerats, och den tidigare appen fungerar inte längre")
	default:
		s.record(s.roleEntry(r, role, email, "", "mfa-enroll"))
		s.mfaNotice(email, "En autentiseringsapp har registrerats")
	}
	writeJSON(w, http.StatusOK, s.fullSession(role, email))
}

// handleAdminMFA visar vilka administratörer som har registrerat appen (GET) och nollställer en (POST).
func (s *server) handleAdminMFA(w http.ResponseWriter, r *http.Request) {
	who, ok := s.adminOK(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodPost {
		if !sameOrigin(r) {
			writeErr(w, http.StatusForbidden, "origin", "Otillåtet ursprung.")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 512)
		var body struct {
			Email string `json:"email"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", "Ogiltig begäran.")
			return
		}
		email := strings.ToLower(strings.TrimSpace(body.Email))
		if _, fixed := s.cfg.adminTOTP[email]; fixed {
			writeErr(w, http.StatusBadRequest, "mfa_env", "Nyckeln kommer från ADMIN_TOTP i Render. Ta bort den där.")
			return
		}
		s.mu.Lock()
		_, found := s.mfaKeys[email]
		delete(s.mfaKeys, email)
		delete(s.mfaPend, email)
		s.mu.Unlock()
		if !found {
			writeErr(w, http.StatusNotFound, "not_found", "Kontot har ingen registrerad app.")
			return
		}
		if s.db != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			if _, err := s.db.do(ctx, "HDEL", mfaKey, email); err != nil {
				log.Printf("kunde inte ta bort nyckel för autentiseringsappen i Upstash: %v", err)
			}
			cancel()
		}
		s.record(s.adminEntry(r, who, email, "mfa-reset"))
		s.mfaNotice(email, "Autentiseringsappen har nollställts av en administratör. Nästa gång loggar du in med en kod via e-post och registrerar appen igen")
	}
	type item struct {
		Email  string `json:"email"`
		Status string `json:"status"` // app, env eller none
	}
	items := []item{}
	s.mu.Lock()
	for _, e := range s.cfg.adminEmails {
		st := "none"
		if _, ok := s.cfg.adminTOTP[e]; ok {
			st = "env"
		} else if _, ok := s.mfaKeys[e]; ok {
			st = "app"
		}
		items = append(items, item{e, st})
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, obj{"mfa": s.cfg.adminMFA, "items": items, "storage": s.mfaStorage()})
}

// ---------------------------------------------------------------------------
// Kundkonton: obegränsade skanningar för betalande kunder. Läggs till, avaktiveras och
// raderas av administratörer; allt loggas i adminloggen.
// ---------------------------------------------------------------------------

const customerKey = "cbom:customers"

type customer struct {
	Email     string    `json:"email"`
	Name      string    `json:"name"`
	Note      string    `json:"note,omitempty"`
	Active    bool      `json:"active"`
	Created   time.Time `json:"created"`
	CreatedBy string    `json:"created_by"`
	LastLogin time.Time `json:"last_login,omitempty"`
}

func (s *server) activeCustomer(email string) (customer, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.customers[email]
	if !ok || !c.Active {
		return customer{}, false
	}
	return *c, true
}

func (s *server) saveCustomer(ctx context.Context, c customer) error {
	if s.db == nil {
		return nil
	}
	raw, _ := json.Marshal(c)
	_, err := s.db.do(ctx, "HSET", customerKey, c.Email, string(raw))
	return err
}

func (s *server) loadCustomers() {
	if s.db == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := s.db.do(ctx, "HGETALL", customerKey)
	if err != nil {
		log.Printf("kunde inte läsa kundkonton från Upstash: %v", err)
		return
	}
	var flat []string
	if err := json.Unmarshal(res, &flat); err != nil {
		log.Printf("kunde inte läsa kundkonton: %v", err)
		return
	}
	m := map[string]*customer{}
	for i := 0; i+1 < len(flat); i += 2 {
		var c customer
		if json.Unmarshal([]byte(flat[i+1]), &c) == nil && c.Email != "" {
			m[c.Email] = &c
		}
	}
	s.mu.Lock()
	s.customers = m
	s.mu.Unlock()
}

// touchCustomer sparar senaste inloggning (fel loggas men stoppar inte inloggningen).
func (s *server) touchCustomer(email string) {
	s.mu.Lock()
	c, ok := s.customers[email]
	if ok {
		c.LastLogin = time.Now().UTC()
	}
	var cp customer
	if ok {
		cp = *c
	}
	s.mu.Unlock()
	if ok {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := s.saveCustomer(ctx, cp); err != nil {
			log.Printf("kunde inte spara kundkonto i Upstash: %v", err)
		}
		cancel()
	}
}

func (s *server) customerItems() []obj {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []obj{}
	for _, c := range s.customers {
		app := "none"
		if _, ok := s.cfg.adminTOTP[c.Email]; ok {
			app = "env"
		} else if _, ok := s.mfaKeys[c.Email]; ok {
			app = "app"
		}
		item := obj{"email": c.Email, "name": c.Name, "note": c.Note, "active": c.Active, "created": c.Created, "created_by": c.CreatedBy, "app": app}
		if !c.LastLogin.IsZero() {
			item["last_login"] = c.LastLogin
		}
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["email"].(string) < out[j]["email"].(string) })
	return out
}

func (s *server) customersReply(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, obj{"items": s.customerItems(), "storage": s.mfaStorage(), "mfa": s.cfg.adminMFA})
}

var nameRe = regexp.MustCompile(`^[\p{L}\p{N} .,&'()/-]{1,100}$`)

// handleAdminCustomers listar kundkonton (GET) och lägger till ett (POST).
func (s *server) handleAdminCustomers(w http.ResponseWriter, r *http.Request) {
	who, ok := s.adminOK(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		s.customersReply(w)
		return
	}
	if !sameOrigin(r) {
		writeErr(w, http.StatusForbidden, "origin", "Otillåtet ursprung.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	var body struct {
		Email string `json:"email"`
		Name  string `json:"name"`
		Note  string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "Ogiltig begäran.")
		return
	}
	email := strings.ToLower(strings.TrimSpace(body.Email))
	if a, err := mail.ParseAddress(email); err != nil || a.Address != email || !strings.Contains(email[strings.LastIndex(email, "@"):], ".") {
		writeErr(w, http.StatusBadRequest, "bad_email", "Ange en giltig e-postadress.")
		return
	}
	name := strings.TrimSpace(body.Name)
	if !nameRe.MatchString(name) {
		writeErr(w, http.StatusBadRequest, "bad_name", "Ange kundens namn eller företag (högst 100 tecken, inga specialtecken).")
		return
	}
	note := strings.TrimSpace(body.Note)
	if len([]rune(note)) > 300 || strings.ContainsAny(note, "<>") {
		writeErr(w, http.StatusBadRequest, "bad_note", "Anteckningen får vara högst 300 tecken, utan < och >.")
		return
	}
	s.mu.Lock()
	if s.customers == nil {
		s.customers = map[string]*customer{}
	}
	if _, exists := s.customers[email]; exists {
		s.mu.Unlock()
		writeErr(w, http.StatusConflict, "exists", "Det finns redan ett konto för adressen.")
		return
	}
	c := customer{Email: email, Name: name, Note: note, Active: true, Created: time.Now().UTC(), CreatedBy: who}
	s.customers[email] = &c
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	err := s.saveCustomer(ctx, c)
	cancel()
	if err != nil {
		s.mu.Lock()
		delete(s.customers, email)
		s.mu.Unlock()
		log.Printf("kunde inte spara kundkonto i Upstash: %v", err)
		writeErr(w, http.StatusServiceUnavailable, "storage", "Kunde inte spara kontot. Försök igen.")
		return
	}
	s.record(s.adminEntry(r, who, email, "customer-add"))
	s.customersReply(w)
}

// handleAdminCustomerUpdate aktiverar eller avaktiverar ett kundkonto.
func (s *server) handleAdminCustomerUpdate(w http.ResponseWriter, r *http.Request) {
	who, ok := s.adminOK(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost || !sameOrigin(r) {
		writeErr(w, http.StatusBadRequest, "bad_request", "Ogiltig begäran.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512)
	var body struct {
		Email  string `json:"email"`
		Active bool   `json:"active"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "Ogiltig begäran.")
		return
	}
	email := strings.ToLower(strings.TrimSpace(body.Email))
	s.mu.Lock()
	c, found := s.customers[email]
	var cp customer
	if found {
		c.Active = body.Active
		cp = *c
	}
	s.mu.Unlock()
	if !found {
		writeErr(w, http.StatusNotFound, "not_found", "Kontot finns inte.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	if err := s.saveCustomer(ctx, cp); err != nil {
		log.Printf("kunde inte spara kundkonto i Upstash: %v", err)
	}
	cancel()
	action := "customer-deactivate"
	if body.Active {
		action = "customer-activate"
	}
	s.record(s.adminEntry(r, who, email, action))
	s.customersReply(w)
}

// handleAdminCustomerDelete raderar ett kundkonto och dess registrerade app.
func (s *server) handleAdminCustomerDelete(w http.ResponseWriter, r *http.Request) {
	who, ok := s.adminOK(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost || !sameOrigin(r) {
		writeErr(w, http.StatusBadRequest, "bad_request", "Ogiltig begäran.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512)
	var body struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "Ogiltig begäran.")
		return
	}
	email := strings.ToLower(strings.TrimSpace(body.Email))
	s.mu.Lock()
	_, found := s.customers[email]
	delete(s.customers, email)
	keepKey := s.isAdminEmailLocked(email) // en administratör behåller sin app
	_, hadKey := s.mfaKeys[email]
	if !keepKey {
		delete(s.mfaKeys, email)
		delete(s.mfaPend, email)
	}
	s.mu.Unlock()
	if !found {
		writeErr(w, http.StatusNotFound, "not_found", "Kontot finns inte.")
		return
	}
	if s.db != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		if _, err := s.db.do(ctx, "HDEL", customerKey, email); err != nil {
			log.Printf("kunde inte radera kundkonto i Upstash: %v", err)
		}
		if hadKey && !keepKey {
			if _, err := s.db.do(ctx, "HDEL", mfaKey, email); err != nil {
				log.Printf("kunde inte ta bort nyckel för autentiseringsappen i Upstash: %v", err)
			}
		}
		cancel()
	}
	s.record(s.adminEntry(r, who, email, "customer-delete"))
	s.customersReply(w)
}

// isAdminEmailLocked är isAdminEmail för anrop som redan håller s.mu (läser bara konfigurationen).
func (s *server) isAdminEmailLocked(email string) bool {
	return hasStr(s.cfg.adminEmails, email)
}

// ---------------------------------------------------------------------------
// Skydd runt engångskoderna: larm via e-post och spärr efter upprepade fel.
// ---------------------------------------------------------------------------

const (
	totpAlertAfter = 5  // larm efter så många fel inom en timme
	totpLockAfter  = 10 // spärr efter så många fel inom en timme
)

// mailAsync skickar e-post i bakgrunden, så att svarstiden är densamma oavsett om något skickas.
func (s *server) mailAsync(to, subject, text string, onErr func()) {
	if s.mail == nil {
		return
	}
	run := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := s.mail.send(ctx, to, subject, text); err != nil {
			log.Printf("kunde inte skicka e-post: %v", err)
			if onErr != nil {
				onErr()
			}
		}
	}
	if s.mailSync {
		run()
		return
	}
	go run()
}

func (s *server) totpFailKey(email string) string { return "totpfail:" + s.mac("email:" + email)[:16] }

func (s *server) totpLocked(email string) bool {
	k := s.totpFailKey(email)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rl[k] = recent(s.rl[k], time.Hour)
	return len(s.rl[k]) >= totpLockAfter
}

// totpFailed räknar ett felaktigt försök med kod från appen. Det loggas i adminloggen när
// larmgränsen och spärrgränsen nås, och kontots ägare får ett mejl.
func (s *server) totpFailed(r *http.Request, role, email string) {
	if !s.roleAllowed(role, email) {
		return
	}
	k := s.totpFailKey(email)
	s.mu.Lock()
	s.rl[k] = append(recent(s.rl[k], time.Hour), time.Now())
	n := len(s.rl[k])
	s.mu.Unlock()
	switch n {
	case totpAlertAfter:
		s.record(s.roleEntry(r, role, email, "", "mfa-failures"))
		s.mailAsync(email, "Misslyckade inloggningsförsök på CBOM-analys", fmt.Sprintf("Någon har angett fel kod från autentiseringsappen %d gånger den senaste timmen för ditt konto på CBOM-analys.\n\nVar det du kan du bortse från det här meddelandet. Var det inte du: kontrollera att ingen annan har tillgång till din telefon, och kontakta en administratör.\n", n), nil)
	case totpLockAfter:
		s.record(s.roleEntry(r, role, email, "", "mfa-locked"))
		s.mailAsync(email, "Inloggningen är tillfälligt spärrad på CBOM-analys", "Inloggning med kod från autentiseringsappen är spärrad i en timme för ditt konto på CBOM-analys, efter för många felaktiga försök.\n\nVar det inte du som försökte logga in: kontakta en administratör.\n", nil)
	}
}

// notifyAdmins mejlar alla administratörer utom den som anges.
func (s *server) notifyAdmins(except, subject, text string) {
	for _, a := range s.cfg.adminEmails {
		if a != except {
			s.mailAsync(a, subject, text, nil)
		}
	}
}

// mfaNotice meddelar kontots ägare när appen registreras, byts eller nollställs.
func (s *server) mfaNotice(email, what string) {
	s.mailAsync(email, "Autentiseringsappen har ändrats för ditt konto på CBOM-analys", fmt.Sprintf("%s för ditt konto på CBOM-analys (%s UTC).\n\nVar det inte du: kontakta en administratör omedelbart.\n", what, time.Now().UTC().Format("2006-01-02 15:04")), nil)
}

func (s *server) handleAdminConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, obj{"email_login": len(s.cfg.adminEmails) > 0, "token_login": s.cfg.adminToken != "", "totp": s.cfg.adminMFA, "mfa": s.cfg.adminMFA,
		"besaid": s.besaid != nil && len(s.cfg.adminEmails) > 0, "besaid_rp": s.besaidRP != nil && len(s.cfg.adminEmails) > 0})
}

// handleAdminLoginStart och handleAccountLoginStart svarar alltid likadant, så att ingen kan ta reda
// på vilka adresser som är administratörer eller kunder.
func (s *server) handleAdminLoginStart(w http.ResponseWriter, r *http.Request) {
	s.loginStart(w, r, roleAdmin)
}

func (s *server) handleAccountLoginStart(w http.ResponseWriter, r *http.Request) {
	s.loginStart(w, r, roleCustomer)
}

func (s *server) loginStart(w http.ResponseWriter, r *http.Request, role string) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method", "Använd POST.")
		return
	}
	if !sameOrigin(r) {
		writeErr(w, http.StatusForbidden, "origin", "Otillåtet ursprung.")
		return
	}
	if !s.allowN(role+"start:"+s.hashIP(s.clientIP(r)), 10, time.Hour) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "För många försök. Försök igen senare.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512)
	var body struct {
		Email  string `json:"email"`
		Method string `json:"method"` // "app" (kod från autentiseringsappen) eller "email" (kod via e-post)
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "Ogiltig begäran.")
		return
	}
	email := strings.ToLower(strings.TrimSpace(body.Email))
	id := newID()
	_, hasApp := s.totpKey(email)
	allowed := s.roleAllowed(role, email)
	title := "CBOM-analys admin"
	if role == roleCustomer {
		title = "ditt konto på CBOM-analys"
	}
	// Svaret är alltid detsamma, så det går inte att se vilka adresser som har konto eller app.
	switch {
	case s.cfg.adminMFA && body.Method == "app":
		// Kod från appen: inget mejl. Utan registrerad app (eller konto) blir alla koder fel.
		if allowed && hasApp && s.allowN(role+"app:"+s.mac("email:" + email)[:16], 4, time.Hour) {
			// Högst 4 försök per timme och adress, med 5 gissningar vardera.
			s.mu.Lock()
			s.pend[id] = &pending{email: email, admin: role == roleAdmin, role: role, totpOnly: true, exp: time.Now().Add(10 * time.Minute)}
			s.mu.Unlock()
		}
	case allowed && s.cfg.adminMFA && hasApp:
		// Reservkod via e-post, till exempel vid ny eller tappad telefon. Inloggning med den leder
		// direkt till registrering av en ny app; den gamla slutar fungera när den nya aktiveras.
		if s.allowN(role+"mail:"+s.mac("email:" + email)[:16], 4, time.Hour) {
			code := newCode()
			text := fmt.Sprintf("Din reservkod för %s är: %s\n\nKoden gäller i 10 minuter. När du loggar in med den får du registrera en ny autentiseringsapp, och den app du har i dag slutar då att fungera.\n\nHar du inte bett om koden: logga inte in med den, och kontakta en administratör.\n", title, code)
			s.mu.Lock()
			s.pend[id] = &pending{email: email, admin: role == roleAdmin, role: role, codeMAC: s.mac("code:" + id + ":" + code), exp: time.Now().Add(10 * time.Minute)}
			s.mu.Unlock()
			s.mailAsync(email, "Reservkod för "+title, text, func() {
				s.mu.Lock()
				delete(s.pend, id)
				s.mu.Unlock()
			})
		}
	case allowed && s.allowN(role+"mail:"+s.mac("email:" + email)[:16], 4, time.Hour):
		code := newCode()
		text := fmt.Sprintf("Din inloggningskod för %s är: %s\n\nKoden gäller i 10 minuter. Har du inte försökt logga in kan du bortse från det här meddelandet.\n", title, code)
		s.mu.Lock()
		s.pend[id] = &pending{email: email, admin: role == roleAdmin, role: role, codeMAC: s.mac("code:" + id + ":" + code), exp: time.Now().Add(10 * time.Minute)}
		s.mu.Unlock()
		// Om utskicket misslyckas tas inloggningsförsöket bort igen.
		s.mailAsync(email, "Inloggningskod för "+title, text, func() {
			s.mu.Lock()
			delete(s.pend, id)
			s.mu.Unlock()
		})
	}
	writeJSON(w, http.StatusOK, obj{"id": id})
}

func (s *server) handleAdminLoginConfirm(w http.ResponseWriter, r *http.Request) {
	s.loginConfirm(w, r, roleAdmin)
}

func (s *server) handleAccountLoginConfirm(w http.ResponseWriter, r *http.Request) {
	s.loginConfirm(w, r, roleCustomer)
}

func (s *server) loginConfirm(w http.ResponseWriter, r *http.Request, role string) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method", "Använd POST.")
		return
	}
	if !sameOrigin(r) {
		writeErr(w, http.StatusForbidden, "origin", "Otillåtet ursprung.")
		return
	}
	if !s.allowN(role+"confirm:"+s.hashIP(s.clientIP(r)), 30, time.Hour) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "För många försök. Försök igen senare.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512)
	var body struct {
		ID   string `json:"id"`
		Code string `json:"code"`
		TOTP string `json:"totp"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "Ogiltig begäran.")
		return
	}
	s.mu.Lock()
	p, ok := s.pend[body.ID]
	if ok && (pendingRole(p) != role || time.Now().After(p.exp)) {
		ok = false
	}
	if !ok {
		s.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "wrong_code", "Fel kod, eller så har koden gått ut.")
		return
	}
	p.attempts++
	if p.attempts > 5 {
		delete(s.pend, body.ID)
		s.mu.Unlock()
		writeErr(w, http.StatusTooManyRequests, "too_many_attempts", "För många felaktiga försök. Begär en ny kod.")
		return
	}
	totpOnly := p.totpOnly
	good := !totpOnly && hmac.Equal([]byte(s.mac("code:"+body.ID+":"+strings.TrimSpace(body.Code))), []byte(p.codeMAC))
	email := p.email
	s.mu.Unlock()
	if totpOnly {
		// Koden från appen. Samma felmeddelande som för e-postkoden. Efter för många fel
		// spärras appinloggningen för kontot en stund, och kontots ägare får ett larm.
		now := time.Now()
		good = !s.totpLocked(email) && s.checkTOTP(email, body.Code, now)
		if !good {
			// En rätt men redan använd kod (samma kod i två webbläsare) räknas inte som ett
			// felförsök och får ett eget besked. Den som inte känner nyckeln kan inte få det.
			if key, has := s.totpKey(email); has && !s.totpLocked(email) && s.roleAllowed(role, email) && s.totpReused(email, key, body.Code, now) {
				writeErr(w, http.StatusBadRequest, "code_used", msgCodeUsed)
				return
			}
			s.totpFailed(r, role, email)
		}
	}
	if !good || !s.roleAllowed(role, email) {
		writeErr(w, http.StatusBadRequest, "wrong_code", "Fel kod, eller så har koden gått ut.")
		return
	}
	if s.cfg.adminMFA && !totpOnly {
		// Inloggning med e-postkod ger bara rätt att registrera en app: första gången, eller en
		// ny telefon om appen redan är registrerad (reservkod). Inget annat.
		_, has := s.totpKey(email)
		kind, action := "enroll", "login-enroll"
		if has {
			if _, fixed := s.cfg.adminTOTP[email]; fixed {
				writeErr(w, http.StatusBadRequest, "mfa_env", "Din nyckel kommer från ADMIN_TOTP i Render. Ändra den där.")
				return
			}
			kind, action = "recover", "login-recover"
		}
		s.mu.Lock()
		delete(s.pend, body.ID)
		s.mu.Unlock()
		s.record(s.roleEntry(r, role, email, "", action))
		tok := s.signSession(session{Host: role + "-" + kind, Email: email, Exp: time.Now().Add(10 * time.Minute).Unix()})
		writeJSON(w, http.StatusOK, obj{"enroll": true, "replace": has, "token": tok, "email": email})
		return
	}
	s.mu.Lock()
	delete(s.pend, body.ID)
	s.mu.Unlock()
	s.record(s.roleEntry(r, role, email, "", "login"))
	writeJSON(w, http.StatusOK, s.fullSession(role, email))
}

const (
	roleAdmin    = "admin"
	roleCustomer = "customer"
)

func pendingRole(p *pending) string {
	if p.admin {
		return roleAdmin
	}
	return p.role
}

func roleTTL(role string) time.Duration {
	if role == roleCustomer {
		return 8 * time.Hour // kunder skannar ofta under en arbetsdag
	}
	return 30 * time.Minute
}

func (s *server) roleAllowed(role, email string) bool {
	if role == roleAdmin {
		return s.isAdminEmail(email)
	}
	_, ok := s.activeCustomer(email)
	return ok
}

// roleEntry loggar i adminloggen: händelsen "admin" för administratörer och "customer" för kunder.
func (s *server) roleEntry(r *http.Request, role, email, detail, action string) histEntry {
	e := s.adminEntry(r, email, detail, action)
	if role == roleCustomer {
		e.Event = "customer"
	}
	return e
}

// fullSession skapar en inloggad session och svaret till webbläsaren.
func (s *server) fullSession(role, email string) obj {
	ttl := roleTTL(role)
	tok := s.signSession(session{Host: role, Email: email, Exp: time.Now().Add(ttl).Unix()})
	out := obj{"token": tok, "email": email, "expires_in": int(ttl.Seconds())}
	if role == roleCustomer {
		if c, ok := s.activeCustomer(email); ok {
			out["name"] = c.Name
		}
		s.touchCustomer(email)
	}
	return out
}

// csvSafe förhindrar att kalkylprogram tolkar fält som formler.
func csvSafe(v string) string {
	if v != "" && strings.ContainsAny(v[:1], "=+-@\t\r") {
		return "'" + v
	}
	return v
}

func (s *server) handleAdminHistory(w http.ResponseWriter, r *http.Request) {
	who, ok := s.adminOK(w, r)
	if !ok {
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	ev := r.URL.Query().Get("event")
	if r.URL.Query().Get("format") == "csv" {
		s.record(s.adminEntry(r, who, q, "csv"))
	} else if q != "" {
		s.record(s.adminEntry(r, who, q, "search"))
	}
	s.mu.Lock()
	var out []histEntry
	for i := len(s.hist) - 1; i >= 0; i-- {
		e := s.hist[i]
		if ev != "" && !hasStr(strings.Split(ev, ","), e.Event) {
			continue
		}
		if q == "" || strings.Contains(strings.ToLower(e.Host+" "+e.Email+" "+e.Name+" "+e.IP+" "+e.Event+" "+e.Result), q) {
			out = append(out, e)
		}
	}
	s.mu.Unlock()
	if r.URL.Query().Get("format") == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="scanhistorik.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"tid", "handelse", "vardnamn", "e-post", "namn", "ip", "resultat"})
		for _, e := range out {
			_ = cw.Write([]string{e.Time.UTC().Format(time.RFC3339), e.Event, csvSafe(e.Host), csvSafe(e.Email), csvSafe(e.Name), e.IP, e.Result})
		}
		cw.Flush()
		return
	}
	if len(out) > 1000 {
		out = out[:1000]
	}
	storage := "memory"
	if s.db != nil {
		storage = "upstash"
	} else if s.cfg.historyFile != "" {
		storage = "file"
	}
	if out == nil {
		out = []histEntry{}
	}
	writeJSON(w, http.StatusOK, obj{"entries": out, "retention_days": s.cfg.retentionDays, "storage": storage})
}

// upstash är en minimal klient för Upstash Redis REST-API:t (POST med kommandot som JSON-array).
type upstash struct {
	url   string
	token string
	hc    *http.Client
}

const (
	histKey  = "cbom:hist"
	blockKey = "cbom:block"
	ownerKey = "cbom:owners"
)

func (u *upstash) do(ctx context.Context, args ...any) (json.RawMessage, error) {
	body, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+u.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := u.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	var out struct {
		Result json.RawMessage `json:"result"`
		Error  string          `json:"error"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("oväntat svar från Upstash (status %d)", resp.StatusCode)
	}
	if out.Error != "" {
		return nil, errors.New(out.Error)
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("Upstash svarade %d", resp.StatusCode)
	}
	return out.Result, nil
}

func (u *upstash) addHist(ctx context.Context, e histEntry) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	_, err = u.do(ctx, "ZADD", histKey, strconv.FormatInt(e.Time.Unix(), 10), string(b))
	return err
}

func (u *upstash) pruneHist(ctx context.Context, cut time.Time) error {
	_, err := u.do(ctx, "ZREMRANGEBYSCORE", histKey, "-inf", strconv.FormatInt(cut.Unix(), 10))
	return err
}

// loadHist läser de senaste limit posterna, äldst först.
func (u *upstash) loadHist(ctx context.Context, limit int) ([]histEntry, error) {
	res, err := u.do(ctx, "ZRANGE", histKey, strconv.Itoa(-limit), "-1")
	if err != nil {
		return nil, err
	}
	var members []string
	if err := json.Unmarshal(res, &members); err != nil {
		return nil, err
	}
	out := make([]histEntry, 0, len(members))
	for _, m := range members {
		var e histEntry
		if json.Unmarshal([]byte(m), &e) == nil {
			out = append(out, e)
		}
	}
	return out, nil
}

func (u *upstash) addBlock(ctx context.Context, d string) error {
	_, err := u.do(ctx, "SADD", blockKey, d)
	return err
}

func (u *upstash) delBlock(ctx context.Context, d string) error {
	_, err := u.do(ctx, "SREM", blockKey, d)
	return err
}

func (u *upstash) loadBlocks(ctx context.Context) ([]string, error) {
	res, err := u.do(ctx, "SMEMBERS", blockKey)
	if err != nil {
		return nil, err
	}
	var list []string
	if err := json.Unmarshal(res, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (s *server) persistHist(e histEntry) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := s.db.addHist(ctx, e); err != nil {
		log.Printf("kunde inte spara historik i Upstash: %v", err)
	}
}

func (s *server) loadBlocks() {
	if s.db == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	list, err := s.db.loadBlocks(ctx)
	if err != nil {
		log.Printf("kunde inte läsa spärrlistan från Upstash: %v", err)
		return
	}
	s.mu.Lock()
	s.dyn = list
	s.mu.Unlock()
}

type blockItem struct {
	Domain    string `json:"domain"`
	Source    string `json:"source"`
	Removable bool   `json:"removable"`
}

func hasStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (s *server) fileBlocks() []string {
	if s.cfg.blocklistFile == "" {
		return nil
	}
	data, err := os.ReadFile(s.cfg.blocklistFile)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		if e := strings.ToLower(strings.TrimSpace(line)); e != "" {
			out = append(out, e)
		}
	}
	return out
}

func (s *server) blockItems() []blockItem {
	items := []blockItem{}
	seen := map[string]bool{}
	add := func(list []string, source string, removable bool) {
		for _, d := range list {
			if !seen[d] {
				seen[d] = true
				items = append(items, blockItem{Domain: d, Source: source, Removable: removable})
			}
		}
	}
	s.mu.Lock()
	dyn := append([]string(nil), s.dyn...)
	s.mu.Unlock()
	add(s.cfg.blocklist, "env", false)
	add(s.fileBlocks(), "file", true)
	add(dyn, "admin", true)
	return items
}

func (s *server) blockStorage() string {
	switch {
	case s.db != nil:
		return "upstash"
	case s.cfg.blocklistFile != "":
		return "file"
	}
	return "memory"
}

func readDomain(w http.ResponseWriter, r *http.Request) (string, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 512)
	var body struct {
		Domain string `json:"domain"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "Ogiltig begäran.")
		return "", false
	}
	d, ok := normalizeHost(cleanDomain(body.Domain))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_host", "Ogiltig domän. Ange till exempel example.org.")
		return "", false
	}
	return d, true
}

func (s *server) blockResponse(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, obj{"items": s.blockItems(), "storage": s.blockStorage()})
}

func (s *server) handleAdminBlock(w http.ResponseWriter, r *http.Request) {
	who, ok := s.adminOK(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodPost {
		d, ok := readDomain(w, r)
		if !ok {
			return
		}
		s.mu.Lock()
		if !hasStr(s.dyn, d) {
			s.dyn = append(s.dyn, d)
		}
		s.mu.Unlock()
		s.record(s.adminEntry(r, who, d, "block"))
		if s.db != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			err := s.db.addBlock(ctx, d)
			cancel()
			if err != nil {
				log.Printf("kunde inte spara spärr i Upstash: %v", err)
				writeErr(w, http.StatusBadGateway, "storage_failed", "Spärren gäller nu men kunde inte sparas permanent. Försök igen.")
				return
			}
		} else if f := s.cfg.blocklistFile; f != "" {
			if fh, err := os.OpenFile(f, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
				_, _ = fh.WriteString(d + "\n")
				fh.Close()
			}
		}
	}
	s.blockResponse(w)
}

func (s *server) handleAdminUnblock(w http.ResponseWriter, r *http.Request) {
	who, ok := s.adminOK(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method", "Använd POST.")
		return
	}
	d, ok := readDomain(w, r)
	if !ok {
		return
	}
	removed := false
	s.mu.Lock()
	for i, x := range s.dyn {
		if x == d {
			s.dyn = append(s.dyn[:i], s.dyn[i+1:]...)
			removed = true
			break
		}
	}
	s.mu.Unlock()
	if s.db != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		if err := s.db.delBlock(ctx, d); err != nil {
			log.Printf("kunde inte ta bort spärr i Upstash: %v", err)
		}
		cancel()
	}
	if f := s.cfg.blocklistFile; f != "" {
		var keep []string
		for _, l := range s.fileBlocks() {
			if l == d {
				removed = true
			} else {
				keep = append(keep, l)
			}
		}
		if removed {
			_ = os.WriteFile(f, []byte(strings.Join(keep, "\n")+"\n"), 0o600)
		}
	}
	if !removed {
		if hasStr(s.cfg.blocklist, d) {
			writeErr(w, http.StatusBadRequest, "env_block", "Domänen är spärrad via miljövariabeln BLOCKLIST i Render. Ta bort den där.")
		} else {
			writeErr(w, http.StatusNotFound, "not_found", "Domänen finns inte i spärrlistan.")
		}
		return
	}
	s.record(s.adminEntry(r, who, d, "unblock"))
	s.blockResponse(w)
}

func parseOwnerMap(s string) map[string][]string {
	out := map[string][]string{}
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ';' || r == '\n' }) {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		if doms := parseList(kv[1]); k != "" && len(doms) > 0 {
			out[k] = doms
		}
	}
	return out
}

func (s *server) ownedDomains(emailDomain string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append(append([]string(nil), s.cfg.ownerMap[emailDomain]...), s.owners[emailDomain]...)
}

// emailAllowed: adressen tillhör webbplatsens domän, eller en administratör har kopplat adressens domän till webbplatsen.
func (s *server) emailAllowed(email, host string) bool {
	if emailMatchesHost(email, host) {
		return true
	}
	at := strings.LastIndex(email, "@")
	if at < 0 {
		return false
	}
	for d := email[at+1:]; strings.Contains(d, "."); d = d[strings.Index(d, ".")+1:] {
		for _, m := range s.ownedDomains(d) {
			if host == m || strings.HasSuffix(host, "."+m) {
				return true
			}
		}
	}
	return false
}

type ownerItem struct {
	EmailDomain string   `json:"email_domain"`
	Domains     []string `json:"domains"`
	Source      string   `json:"source"`
	Removable   bool     `json:"removable"`
}

func (s *server) ownerItems() []ownerItem {
	items := []ownerItem{}
	s.mu.Lock()
	for k, v := range s.cfg.ownerMap {
		items = append(items, ownerItem{EmailDomain: k, Domains: v, Source: "env"})
	}
	for k, v := range s.owners {
		items = append(items, ownerItem{EmailDomain: k, Domains: v, Source: "admin", Removable: true})
	}
	s.mu.Unlock()
	sort.Slice(items, func(i, j int) bool { return items[i].EmailDomain < items[j].EmailDomain })
	return items
}

func (u *upstash) setOwner(ctx context.Context, emailDomain string, domains []string) error {
	_, err := u.do(ctx, "HSET", ownerKey, emailDomain, strings.Join(domains, ","))
	return err
}

func (u *upstash) delOwner(ctx context.Context, emailDomain string) error {
	_, err := u.do(ctx, "HDEL", ownerKey, emailDomain)
	return err
}

func (u *upstash) loadOwners(ctx context.Context) (map[string][]string, error) {
	res, err := u.do(ctx, "HGETALL", ownerKey)
	if err != nil {
		return nil, err
	}
	var flat []string
	if err := json.Unmarshal(res, &flat); err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for i := 0; i+1 < len(flat); i += 2 {
		out[flat[i]] = parseList(flat[i+1])
	}
	return out, nil
}

func (s *server) loadOwners() {
	if s.db == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	m, err := s.db.loadOwners(ctx)
	if err != nil {
		log.Printf("kunde inte läsa kopplingar från Upstash: %v", err)
		return
	}
	s.mu.Lock()
	s.owners = m
	s.mu.Unlock()
}

func (s *server) handleAdminOwners(w http.ResponseWriter, r *http.Request) {
	who, ok := s.adminOK(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		var body struct {
			EmailDomain string   `json:"email_domain"`
			Domains     []string `json:"domains"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", "Ogiltig begäran.")
			return
		}
		ed, valid := normalizeHost(cleanDomain(body.EmailDomain))
		if !valid {
			writeErr(w, http.StatusBadRequest, "invalid_host", "Ogiltig e-postdomän. Ange till exempel foretag.se.")
			return
		}
		var doms []string
		for _, d := range body.Domains {
			nd, v := normalizeHost(cleanDomain(d))
			if !v {
				writeErr(w, http.StatusBadRequest, "invalid_host", "Ogiltig domän: "+strings.TrimSpace(d))
				return
			}
			if !hasStr(doms, nd) {
				doms = append(doms, nd)
			}
		}
		if len(doms) == 0 || len(doms) > 50 {
			writeErr(w, http.StatusBadRequest, "bad_request", "Ange mellan 1 och 50 domäner.")
			return
		}
		s.mu.Lock()
		s.owners[ed] = doms
		s.mu.Unlock()
		s.record(s.adminEntry(r, who, ed+" -> "+strings.Join(doms, ","), "owner-set"))
		if s.db != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			err := s.db.setOwner(ctx, ed, doms)
			cancel()
			if err != nil {
				log.Printf("kunde inte spara koppling i Upstash: %v", err)
				writeErr(w, http.StatusBadGateway, "storage_failed", "Kopplingen gäller nu men kunde inte sparas permanent. Försök igen.")
				return
			}
		}
	}
	writeJSON(w, http.StatusOK, obj{"items": s.ownerItems(), "storage": s.blockStorage()})
}

func (s *server) handleAdminOwnerRemove(w http.ResponseWriter, r *http.Request) {
	who, ok := s.adminOK(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method", "Använd POST.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512)
	var body struct {
		EmailDomain string `json:"email_domain"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "Ogiltig begäran.")
		return
	}
	ed := cleanDomain(body.EmailDomain)
	s.mu.Lock()
	_, found := s.owners[ed]
	delete(s.owners, ed)
	s.mu.Unlock()
	if s.db != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		if err := s.db.delOwner(ctx, ed); err != nil {
			log.Printf("kunde inte ta bort koppling i Upstash: %v", err)
		}
		cancel()
	}
	if !found {
		if _, inEnv := s.cfg.ownerMap[ed]; inEnv {
			writeErr(w, http.StatusBadRequest, "env_owner", "Kopplingen kommer från miljövariabeln OWNER_MAP i Render. Ändra den där.")
		} else {
			writeErr(w, http.StatusNotFound, "not_found", "Kopplingen finns inte.")
		}
		return
	}
	s.record(s.adminEntry(r, who, ed, "owner-remove"))
	writeJSON(w, http.StatusOK, obj{"items": s.ownerItems(), "storage": s.blockStorage()})
}

// ---------------------------------------------------------------------------
// Dataskydd (GDPR): tillgång och radering
// ---------------------------------------------------------------------------

type rawHist struct {
	raw string
	e   histEntry
}

func (u *upstash) loadHistRaw(ctx context.Context, limit int) ([]rawHist, error) {
	res, err := u.do(ctx, "ZRANGE", histKey, strconv.Itoa(-limit), "-1")
	if err != nil {
		return nil, err
	}
	var members []string
	if err := json.Unmarshal(res, &members); err != nil {
		return nil, err
	}
	out := make([]rawHist, 0, len(members))
	for _, m := range members {
		var e histEntry
		if json.Unmarshal([]byte(m), &e) == nil {
			out = append(out, rawHist{raw: m, e: e})
		}
	}
	return out, nil
}

func (u *upstash) delHistMembers(ctx context.Context, members []string) error {
	for len(members) > 0 {
		n := 100
		if len(members) < n {
			n = len(members)
		}
		args := []any{"ZREM", histKey}
		for _, m := range members[:n] {
			args = append(args, m)
		}
		if _, err := u.do(ctx, args...); err != nil {
			return err
		}
		members = members[n:]
	}
	return nil
}

type gdprFilter struct {
	email string
	ip    string
	host  string
}

// ipCandidates returnerar de värden en IP-adress kan vara lagrad som (klartext, /64 för IPv6, eller hash).
func (s *server) ipCandidates(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	ip := net.ParseIP(raw)
	if ip == nil {
		return []string{raw} // kan vara en hash
	}
	if ip.To4() == nil {
		ip = ip.Mask(net.CIDRMask(64, 128))
	}
	return []string{ip.String(), s.hashIP(ip.String())}
}

func (f gdprFilter) match(e histEntry, ipc []string) bool {
	if e.Event == "admin" { // adminloggen är ansvarsloggning och raderas inte här
		return false
	}
	if f.email != "" && strings.ToLower(e.Email) != f.email {
		return false
	}
	if f.ip != "" && !hasStr(ipc, e.IP) {
		return false
	}
	if f.host != "" && !(e.Host == f.host || strings.HasSuffix(e.Host, "."+f.host)) {
		return false
	}
	return true
}

func (s *server) handleAdminGDPR(w http.ResponseWriter, r *http.Request) {
	who, ok := s.adminOK(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method", "Använd POST.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var body struct {
		Email  string `json:"email"`
		IP     string `json:"ip"`
		Host   string `json:"host"`
		Delete bool   `json:"delete"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "Ogiltig begäran.")
		return
	}
	f := gdprFilter{email: strings.ToLower(strings.TrimSpace(body.Email)), ip: strings.TrimSpace(body.IP), host: cleanDomain(body.Host)}
	if f.email == "" && f.ip == "" && f.host == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "Ange minst en av e-postadress, IP-adress eller domän.")
		return
	}
	ipc := s.ipCandidates(f.ip)

	var matches []histEntry
	var rawMatches []string
	if s.db != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		all, err := s.db.loadHistRaw(ctx, 50000)
		cancel()
		if err != nil {
			log.Printf("kunde inte läsa historik från Upstash: %v", err)
			writeErr(w, http.StatusBadGateway, "storage_failed", "Kunde inte läsa historiken från databasen. Försök igen.")
			return
		}
		for _, rh := range all {
			if f.match(rh.e, ipc) {
				matches = append(matches, rh.e)
				rawMatches = append(rawMatches, rh.raw)
			}
		}
	} else {
		s.mu.Lock()
		for _, e := range s.hist {
			if f.match(e, ipc) {
				matches = append(matches, e)
			}
		}
		s.mu.Unlock()
	}

	deleted := 0
	if body.Delete && len(matches) > 0 {
		if s.db != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
			err := s.db.delHistMembers(ctx, rawMatches)
			cancel()
			if err != nil {
				log.Printf("kunde inte radera i Upstash: %v", err)
				writeErr(w, http.StatusBadGateway, "storage_failed", "Raderingen i databasen misslyckades. Försök igen.")
				return
			}
		}
		s.mu.Lock()
		keep := s.hist[:0]
		for _, e := range s.hist {
			if !f.match(e, ipc) {
				keep = append(keep, e)
			}
		}
		s.hist = keep
		if f.email != "" {
			for id, p := range s.pend {
				if p.email == f.email {
					delete(s.pend, id)
				}
			}
			delete(s.rl, "mail:"+s.mac("email:" + f.email)[:16])
		}
		s.mu.Unlock()
		s.rewriteHistory()
		deleted = len(matches)
		s.record(s.adminEntry(r, who, fmt.Sprintf("%d poster", deleted), "gdpr-delete"))
	}
	sample := matches
	if len(sample) > 1000 {
		sample = sample[len(sample)-1000:]
	}
	if sample == nil {
		sample = []histEntry{}
	}
	writeJSON(w, http.StatusOK, obj{"matched": len(matches), "deleted": deleted, "sample": sample})
}

func (s *server) handleVerifyStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method", "Använd POST.")
		return
	}
	if !sameOrigin(r) {
		writeErr(w, http.StatusForbidden, "origin", "Otillåtet ursprung.")
		return
	}
	ipHash := s.hashIP(s.clientIP(r))
	if !s.allowRequest(ipHash) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "För många anrop. Försök igen senare.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	var body struct {
		Name    string `json:"name"`
		Email   string `json:"email"`
		Host    string `json:"host"`
		Consent bool   `json:"consent"`
		Lang    string `json:"lang"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "Ogiltig begäran.")
		return
	}
	if !body.Consent {
		writeErr(w, http.StatusBadRequest, "consent", "Du behöver bekräfta att du äger webbplatsen eller har tillstånd att skanna den.")
		return
	}
	host, ok := normalizeHost(body.Host)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_host", "Ange ett publikt värdnamn, till exempel example.org.")
		return
	}
	name, ok := cleanName(body.Name)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_name", "Ange ditt namn med bokstäver (2–100 tecken).")
		return
	}
	email, ok := cleanEmail(body.Email)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_email", "Ange en giltig e-postadress.")
		return
	}
	if s.blocked(host) {
		writeErr(w, http.StatusForbidden, "blocked", "Ägaren till webbplatsen har begärt att den inte ska skannas av tjänsten.")
		return
	}
	if s.cfg.emailPolicy == "domain" && !s.emailAllowed(email, host) {
		msg := "E-postadressen måste tillhöra webbplatsens domän, till exempel namn@" + host + "."
		if s.cfg.contact != "" {
			msg += " Äger ni webbplatsen men saknar e-post på domänen? Kontakta " + s.cfg.contact + "."
		}
		writeErr(w, http.StatusBadRequest, "email_domain", msg)
		return
	}
	exempt := s.isUnlimited(email)
	if left := s.cooldownLeft(s.mac("host:" + host)[:16]); left > 0 && !exempt {
		writeErr(w, http.StatusTooManyRequests, "cooldown", fmt.Sprintf("Webbplatsen skannades nyss. Försök igen om %d minuter.", int(left.Minutes())+1))
		return
	}
	startKey, mailKey := "start:"+ipHash, "mail:"+s.mac("email:" + email)[:16]
	if !exempt {
		if !s.allowN(startKey, 5, time.Hour) || !s.allowN(mailKey, 3, time.Hour) {
			writeErr(w, http.StatusTooManyRequests, "rate_limited", "För många begäranden om kod. Försök igen senare.")
			return
		}
		if !s.allowMailToday() {
			writeErr(w, http.StatusServiceUnavailable, "mail_cap", "Tjänsten kan inte skicka fler koder idag. Försök igen i morgon.")
			return
		}
	}
	id, code := newID(), newCode()
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	subject := "Din kod för CBOM-analys"
	text := fmt.Sprintf("Din kod för att skanna %s med CBOM-analys är: %s\n\nKoden gäller i 15 minuter. Har du inte begärt den kan du bortse från det här meddelandet.\n", host, code)
	if body.Lang == "en" {
		subject = "Your code for CBOM-analys"
		text = fmt.Sprintf("Your code to scan %s with CBOM-analys is: %s\n\nThe code is valid for 15 minutes. If you did not request it, you can ignore this message.\n", host, code)
	}
	if err := s.mail.send(ctx, email, subject, text); err != nil {
		log.Printf("kunde inte skicka e-post: %v", err)
		if !exempt {
			s.refund(startKey, mailKey) // ett misslyckat utskick ska inte räknas mot användarens gräns
		}
		writeErr(w, http.StatusBadGateway, "mail_failed", "Kunde inte skicka e-post just nu. Försök igen senare.")
		return
	}
	s.mu.Lock()
	s.pend[id] = &pending{name: name, email: email, host: host, codeMAC: s.mac("code:" + id + ":" + code), exp: time.Now().Add(15 * time.Minute)}
	if len(s.pend) > 5000 {
		for k, p := range s.pend {
			if time.Now().After(p.exp) {
				delete(s.pend, k)
			}
		}
	}
	s.mu.Unlock()
	ipShown := ipHash
	if s.cfg.logIPPlain {
		ipShown = s.clientIP(r)
	}
	log.Printf("ip=%s verify_start result=sent", ipHash)
	he := histEntry{Time: time.Now().UTC(), Event: "verify", Host: host, IP: ipShown, Result: "code_sent"}
	if s.cfg.logIdentity {
		he.Email, he.Name = email, name
	}
	s.record(he)
	writeJSON(w, http.StatusOK, obj{"id": id, "expires_in": 900})
}

func (s *server) handleVerifyConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method", "Använd POST.")
		return
	}
	if !sameOrigin(r) {
		writeErr(w, http.StatusForbidden, "origin", "Otillåtet ursprung.")
		return
	}
	ipHash := s.hashIP(s.clientIP(r))
	if !s.allowRequest(ipHash) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "För många anrop. Försök igen senare.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var body struct {
		ID   string `json:"id"`
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "Ogiltig begäran.")
		return
	}
	s.mu.Lock()
	p, ok := s.pend[body.ID]
	if ok && p.admin {
		ok = false
	}
	if ok && time.Now().After(p.exp) {
		delete(s.pend, body.ID)
		ok = false
	}
	if !ok {
		s.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "expired", "Koden har gått ut eller finns inte. Begär en ny kod.")
		return
	}
	p.attempts++
	if p.attempts > 5 {
		delete(s.pend, body.ID)
		s.mu.Unlock()
		writeErr(w, http.StatusTooManyRequests, "too_many_attempts", "För många felaktiga försök. Begär en ny kod.")
		return
	}
	good := hmac.Equal([]byte(s.mac("code:"+body.ID+":"+strings.TrimSpace(body.Code))), []byte(p.codeMAC))
	host, email, name := p.host, p.email, p.name
	if good {
		delete(s.pend, body.ID)
	}
	s.mu.Unlock()
	if !good {
		writeErr(w, http.StatusBadRequest, "wrong_code", "Fel kod. Försök igen.")
		return
	}
	tok := s.signSession(session{Host: host, Email: email, Name: name, Exp: time.Now().Add(30 * time.Minute).Unix()})
	writeJSON(w, http.StatusOK, obj{"token": tok, "host": host, "expires_in": 1800})
}

// ---------------------------------------------------------------------------
// TLS-skanning
// ---------------------------------------------------------------------------

type scanner struct {
	host string
	ips  []net.IP
	used net.IP
	port int
}

type scanInfo struct {
	used     net.IP
	all      []net.IP
	port     int
	trust    string // "true", "false" eller tom om inget certifikat
	trustErr string
}

// verifyChain kontrollerar certifikatkedjan mot systemets rotcertifikat och att den gäller för värdnamnet.
func verifyChain(host string, chain []*x509.Certificate) (bool, string) {
	if len(chain) == 0 {
		return false, "no-certificate"
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter})
	if err == nil {
		return true, ""
	}
	var invErr x509.CertificateInvalidError
	var hostErr x509.HostnameError
	var authErr x509.UnknownAuthorityError
	var algErr x509.InsecureAlgorithmError
	switch {
	case errors.As(err, &invErr) && invErr.Reason == x509.Expired:
		return false, "expired"
	case errors.As(err, &hostErr):
		return false, "hostname-mismatch"
	case errors.As(err, &authErr):
		return false, "untrusted-issuer"
	case errors.As(err, &algErr):
		return false, "insecure-algorithm"
	}
	return false, "invalid"
}

// dial provar adresserna i ordning (IPv4 först). När en adress fungerat används den för resten av skanningen.
func portOr443(p int) int {
	if p == 0 {
		return 443
	}
	return p
}

func (sc *scanner) dial(ctx context.Context) (net.Conn, error) {
	order := sc.ips
	if sc.used != nil {
		order = []net.IP{sc.used}
	}
	var lastErr error = errors.New("inga adresser att ansluta till")
	for _, ip := range order {
		d := net.Dialer{Timeout: 5 * time.Second}
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(portOr443(sc.port))))
		if err == nil {
			sc.used = ip
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (sc *scanner) handshake(ctx context.Context, cfg *tls.Config) (tls.ConnectionState, error) {
	conn, err := sc.dial(ctx)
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

// legacySuiteIDs listar alla sviter för TLS 1.2 och äldre, även osäkra (3DES, RSA-nyckelutbyte).
// De sätts uttryckligen i tls.Config.CipherSuites vid skanningen, så de fungerar utan
// GODEBUG tls3des/tlsrsakex (de styrde bara standardlistan och togs bort i Go 1.27).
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
	var chain []*x509.Certificate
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
			chain = cs.PeerCertificates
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

	info := scanInfo{used: sc.used, all: sc.ips, port: sc.port}
	if leaf != nil {
		ok, reason := verifyChain(host, chain)
		info.trust, info.trustErr = strconv.FormatBool(ok), reason
	}
	return buildBOM(host, protos, leaf, pqc, group, info)
}

func buildBOM(host string, protos []protoRes, leaf *x509.Certificate, pqc, group string, info scanInfo) obj {
	port := portOr443(info.port)
	hostRef := "host/" + refRe.ReplaceAllString(fmt.Sprintf("%s-%d", host, port), "_")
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
		ref := "crypto/protocol/" + refRe.ReplaceAllString(fmt.Sprintf("%s-%d-tls%s", host, port, p.v), "_")
		suites := []obj{}
		for _, n := range p.suites {
			suites = append(suites, obj{"name": n})
		}
		comps = append(comps, obj{
			"type": "cryptographic-asset", "bom-ref": ref, "name": fmt.Sprintf("TLS %s on %s:%d", p.v, host, port),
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
	if info.trust != "" {
		hostProps = append(hostProps, prop("cbom-scan:cert-trusted", info.trust))
		if info.trustErr != "" {
			hostProps = append(hostProps, prop("cbom-scan:cert-error", info.trustErr))
		}
	}
	if info.used != nil {
		ver := "IPv6"
		if info.used.To4() != nil {
			ver = "IPv4"
		}
		hostProps = append(hostProps, prop("cbom-scan:ip", info.used.String()), prop("cbom-scan:ip-version", ver))
		var all []string
		for _, ip := range info.all {
			all = append(all, ip.String())
		}
		hostProps = append(hostProps, prop("cbom-scan:resolved-ips", strings.Join(all, ",")))
	}
	comps = append(comps, obj{"type": "application", "bom-ref": hostRef, "name": fmt.Sprintf("%s:%d", host, port), "properties": hostProps})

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
	who := "-"
	var sEmail, sName string
	ipShown := ipHash
	if s.cfg.logIPPlain {
		ipShown = ip
	}
	logf := func(host, result string) {
		// Standardloggen (stdout) innehåller inga personuppgifter: IP-adressen är alltid hashad,
		// identiteten är ett hashat id och domänen loggas bara om LOG_HOSTS=true.
		h := "-"
		if s.cfg.logHosts && host != "-" {
			h = host
		}
		log.Printf("ip=%s host=%s who=%s result=%s ms=%d", ipHash, h, who, result, time.Since(start).Milliseconds())
		if host != "-" && (result == "ok" || sEmail != "") {
			e := histEntry{Time: time.Now().UTC(), Event: "scan", Host: host, IP: ipShown, Result: result}
			if s.cfg.logIdentity {
				e.Email, e.Name = sEmail, sName
			}
			s.record(e)
		}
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
		Host  string `json:"host"`
		Token string `json:"token"`
		Port  int    `json:"port"`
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

	adminWho := ""
	if ss, valid := s.checkSession(body.Token, "admin"); valid && s.isAdminEmail(ss.Email) {
		adminWho = ss.Email // administratörer slipper e-postverifiering och väntetid, men loggas
	}
	custWho, custName := "", ""
	if adminWho == "" {
		if ss, valid := s.checkSession(body.Token, roleCustomer); valid {
			c, active := s.activeCustomer(ss.Email)
			if !active {
				logf(host, "customer_inactive")
				writeErr(w, http.StatusForbidden, "customer_inactive", "Kontot är avaktiverat. Kontakta oss om du har frågor.")
				return
			}
			custWho, custName = ss.Email, c.Name
			if s.cfg.emailPolicy == "domain" && !s.emailAllowed(custWho, host) {
				logf(host, "domain_not_allowed")
				writeErr(w, http.StatusForbidden, "domain_not_allowed", "Ditt konto får skanna domäner som hör till din e-postadress, och domäner som vi har kopplat till kontot. Kontakta oss för att lägga till fler.")
				return
			}
		}
	}
	unlimited := adminWho != "" || custWho != "" // kunder med konto har obegränsade skanningar
	if !unlimited {
		if ss, valid := s.checkSession(body.Token, host); valid && s.isUnlimited(ss.Email) {
			unlimited = true
		}
	}
	port := 443
	if body.Port != 0 && body.Port != 443 {
		if adminWho == "" {
			logf(host, "port_not_allowed")
			writeErr(w, http.StatusForbidden, "port_not_allowed", "Bara administratörer kan skanna andra portar än 443.")
			return
		}
		if body.Port < 1 || body.Port > 65535 {
			writeErr(w, http.StatusBadRequest, "bad_request", "Ogiltigt portnummer.")
			return
		}
		port = body.Port
	}
	hk := s.mac("host:" + host)[:16]
	if left := s.cooldownLeft(hk); left > 0 && !unlimited {
		logf(host, "cooldown")
		writeErr(w, http.StatusTooManyRequests, "cooldown", fmt.Sprintf("Webbplatsen skannades nyss. Försök igen om %d minuter.", int(left.Minutes())+1))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 75*time.Second)
	defer cancel()

	if adminWho != "" {
		sEmail, sName = adminWho, "admin"
		if s.cfg.logIdentity {
			who = "admin:" + s.mac("email:" + adminWho)[:10]
		}
	} else if custWho != "" {
		sEmail, sName = custWho, custName+" (kund)"
		if s.cfg.logIdentity {
			who = "kund:" + s.mac("email:" + custWho)[:10]
		}
	} else if s.cfg.mode == "email" {
		ss, ok := s.checkSession(body.Token, host)
		if !ok {
			logf(host, "email_required")
			writeErr(w, http.StatusForbidden, "email_required", "Bekräfta din e-postadress för att skanna den här webbplatsen.")
			return
		}
		sEmail, sName = ss.Email, ss.Name
		if s.cfg.logIdentity {
			who = "id:" + s.mac("email:" + ss.Email)[:10]
		}
	}

	if !unlimited {
		if allowed, msg := s.allowScan(ipHash, hk); !allowed {
			logf(host, "rate_limited")
			writeErr(w, http.StatusTooManyRequests, "rate_limited", msg)
			return
		}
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
	targets, err := pickPublicIPs(rctx, host)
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

	sc := &scanner{host: host, ips: targets, port: port}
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
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if !strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/admin/api/") {
			h.Set("Cache-Control", "no-cache") // webbläsaren hämtar alltid senaste versionen efter en uppdatering
		}
		if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
			h.Set("Strict-Transport-Security", "max-age=15552000")
		}
		next.ServeHTTP(w, r)
	})
}

func main() {
	cfg := loadConfig()
	s := &server{
		cfg:    cfg,
		sem:    make(chan struct{}, cfg.maxConcurrent),
		ips:    map[string][]time.Time{},
		scans:  map[string][]time.Time{},
		hosts:  map[string]time.Time{},
		rl:     map[string][]time.Time{},
		pend:   map[string]*pending{},
		owners: map[string][]string{},
	}
	switch {
	case cfg.mailProvider == "log":
		s.mail = logMailer{}
		log.Println("VARNING: MAIL_PROVIDER=log skriver engångskoder i loggen. Använd bara för test.")
	case cfg.brevoKey != "" && cfg.mailFrom != "":
		s.mail = brevoMailer{apiKey: cfg.brevoKey, from: cfg.mailFrom, fromName: cfg.mailFromName}
	}
	besaid, err := newBesaidOIDC(os.Getenv("BESAID_OIDC_ISSUER"), os.Getenv("BESAID_OIDC_CLIENT_ID"),
		os.Getenv("BESAID_OIDC_CLIENT_SECRET"), os.Getenv("BESAID_OIDC_REDIRECT_URIS"))
	if err != nil {
		log.Fatalf("BesaID: %v", err)
	}
	if besaid != nil {
		s.besaid = besaid
		log.Printf("Inloggning med BesaID för administratörer är på (%s).", besaid.issuer)
	}
	besaidRP, err := newBesaidRP(os.Getenv("BESAID_SERVER_URL"), os.Getenv("BESAID_RP_CERT"), os.Getenv("BESAID_RP_KEY"),
		os.Getenv("BESAID_USER_CA_CERT"), time.Now())
	if err != nil {
		log.Fatalf("BesaID (RP): %v", err)
	}
	if besaidRP != nil {
		s.besaidRP = besaidRP
		log.Printf("Inloggning med BesaID direkt mot RP-API:t är på, /admin2.html (e-tjänst %q, certifikatet gäller till %s).", besaidRP.name, besaidRP.cert.NotAfter.Format("2006-01-02"))
	}
	if cfg.upstashURL != "" {
		s.db = &upstash{url: cfg.upstashURL, token: cfg.upstashToken, hc: &http.Client{Timeout: 8 * time.Second}}
		log.Println("Historik och spärrlista sparas i Upstash Redis.")
	}
	s.loadHistory()
	s.loadBlocks()
	s.loadOwners()
	s.loadMFA()
	s.loadCustomers()
	if cfg.adminMFA && s.db == nil {
		log.Println("VARNING: tvåstegsverifiering utan Upstash: registrerade appar glöms vid omstart och måste registreras igen")
	}
	go func() {
		for range time.Tick(6 * time.Hour) {
			s.rewriteHistory()
		}
	}()
	if len(cfg.adminEmails) > 0 && s.mail == nil {
		log.Fatal("ADMIN_EMAILS kräver e-postinställningar (BREVO_API_KEY och MAIL_FROM, eller MAIL_PROVIDER=log för test)")
	}
	if cfg.mode == "email" && s.mail == nil {
		log.Fatal("MODE=email kräver BREVO_API_KEY och MAIL_FROM (eller MAIL_PROVIDER=log för test)")
	}
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, obj{"mode": cfg.mode, "email_policy": cfg.emailPolicy, "accounts": s.mail != nil, "mfa": cfg.adminMFA})
	})
	mux.HandleFunc("/api/scan", s.handleScan)
	if cfg.mode == "email" {
		mux.HandleFunc("/api/verify/start", s.handleVerifyStart)
		mux.HandleFunc("/api/verify/confirm", s.handleVerifyConfirm)
	}
	if cfg.adminToken != "" || len(cfg.adminEmails) > 0 {
		mux.HandleFunc("/admin/api/config", s.handleAdminConfig)
		mux.HandleFunc("/admin/api/history", s.handleAdminHistory)
		mux.HandleFunc("/admin/api/block", s.handleAdminBlock)
		mux.HandleFunc("/admin/api/unblock", s.handleAdminUnblock)
		mux.HandleFunc("/admin/api/owners", s.handleAdminOwners)
		mux.HandleFunc("/admin/api/owners/remove", s.handleAdminOwnerRemove)
		mux.HandleFunc("/admin/api/gdpr", s.handleAdminGDPR)
		mux.HandleFunc("/admin/api/customers", s.handleAdminCustomers)
		mux.HandleFunc("/admin/api/customers/update", s.handleAdminCustomerUpdate)
		mux.HandleFunc("/admin/api/customers/delete", s.handleAdminCustomerDelete)
	}
	if len(cfg.adminEmails) > 0 {
		mux.HandleFunc("/admin/api/login/start", s.handleAdminLoginStart)
		mux.HandleFunc("/admin/api/login/confirm", s.handleAdminLoginConfirm)
		mux.HandleFunc("/admin/api/mfa/setup", s.handleMFASetup)
		mux.HandleFunc("/admin/api/mfa/activate", s.handleMFAActivate)
		mux.HandleFunc("/admin/api/mfa", s.handleAdminMFA)
		if s.besaid != nil {
			mux.HandleFunc("/admin/api/besaid/start", s.handleBesaidStart)
			mux.HandleFunc("/admin/api/besaid/callback", s.handleBesaidCallback)
			mux.HandleFunc("/admin/api/besaid/finish", s.handleBesaidFinish)
		}
		if s.besaidRP != nil {
			mux.HandleFunc("/admin/api/besaidrp/start", s.handleBesaidRPStart)
			mux.HandleFunc("/admin/api/besaidrp/qr", s.handleBesaidRPQR)
			mux.HandleFunc("/admin/api/besaidrp/status", s.handleBesaidRPStatus)
			mux.HandleFunc("/admin/api/besaidrp/cancel", s.handleBesaidRPCancel)
		}
	}
	if s.mail != nil {
		// Kundkonton loggar in med samma metod som administratörer.
		mux.HandleFunc("/api/account/login/start", s.handleAccountLoginStart)
		mux.HandleFunc("/api/account/login/confirm", s.handleAccountLoginConfirm)
		mux.HandleFunc("/api/account/mfa/setup", s.handleMFASetup)
		mux.HandleFunc("/api/account/mfa/activate", s.handleMFAActivate)
	}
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()
	<-ctx.Done()
	log.Println("stänger ner, väntar på pågående skanningar ...")
	sctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	s.rewriteHistory()
}
