package main

// Inloggning för administratörer med BesaID via BesaID:s OIDC-provider
// (besaid-oidc). CBOM-analys är en vanlig OIDC-klient: authorization code flow
// med PKCE (S256), klienthemlighet och ID-token signerad med RS256, som
// kontrolleras mot providerns JWKS. Själva inloggningen i BesaID-appen är
// ML-DSA-65 och kontrolleras av besaid-oidc; här kontrolleras ID-token.
//
// BesaID räcker ensam: nyckeln i telefonen och PIN-koden är två faktorer, så
// varken e-postkod eller kod från autentiseringsappen behövs.
//
// Miljövariabler (alla krävs för att slå på funktionen):
//
//	BESAID_OIDC_ISSUER         https://besaid-oidc.onrender.com
//	BESAID_OIDC_CLIENT_ID      klientens id i besaid-oidc
//	BESAID_OIDC_CLIENT_SECRET  klienthemligheten (visas en gång när klienten skapas)
//	BESAID_OIDC_REDIRECT_URIS  kommaseparerade, t.ex.
//	                           https://cbom.techstage.se/admin/api/besaid/callback,https://cbom-analys.onrender.com/admin/api/besaid/callback
//
// Flödet:
//
//	GET  /admin/api/besaid/start     sparar state, nonce och PKCE, sätter en kaka som binder
//	                                 flödet till webbläsaren och skickar vidare till BesaID
//	GET  /admin/api/besaid/callback  kontrollerar state och kakan, växlar koden mot token,
//	                                 kontrollerar ID-token och skickar till /admin.html#besaid=<id>
//	POST /admin/api/besaid/finish    växlar engångs-id:t mot en adminsession (30 minuter)

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	besaidCookie   = "cbom_besaid"
	besaidFlowTTL  = 10 * time.Minute
	besaidHandoff  = time.Minute
	besaidMaxFlows = 500
	besaidACR      = "urn:besaid:ac:hardware-key"
	besaidSkew     = time.Minute
)

type besaidOIDC struct {
	issuer, clientID, secret string
	redirects                []string
	hc                       *http.Client
	now                      func() time.Time

	mu       sync.Mutex
	flows    map[string]*besaidFlow // state -> flöde
	handoffs map[string]besaidHand  // engångs-id -> inloggad administratör
	disc     *besaidDiscovery
	discAt   time.Time
	keys     map[string]*rsa.PublicKey
	keysAt   time.Time
}

type besaidFlow struct {
	nonce, verifier, redirect, bind string
	exp                             time.Time
}

type besaidHand struct {
	email string
	exp   time.Time
}

type besaidDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// newBesaidOIDC läser konfigurationen. nil = funktionen är avstängd.
func newBesaidOIDC(issuer, clientID, secret, redirects string) (*besaidOIDC, error) {
	issuer = strings.TrimRight(strings.TrimSpace(issuer), "/")
	clientID, secret = strings.TrimSpace(clientID), strings.TrimSpace(secret)
	if issuer == "" && clientID == "" && secret == "" && strings.TrimSpace(redirects) == "" {
		return nil, nil
	}
	if !strings.HasPrefix(issuer, "https://") {
		return nil, errors.New("BESAID_OIDC_ISSUER måste börja med https://")
	}
	if clientID == "" || secret == "" {
		return nil, errors.New("BESAID_OIDC_CLIENT_ID och BESAID_OIDC_CLIENT_SECRET krävs")
	}
	var list []string
	for _, r := range strings.Split(redirects, ",") {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		u, err := url.Parse(r)
		if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.Path != "/admin/api/besaid/callback" ||
			(u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"))) {
			return nil, fmt.Errorf("BESAID_OIDC_REDIRECT_URIS: %q ska vara https://<värd>/admin/api/besaid/callback", r)
		}
		list = append(list, r)
	}
	if len(list) == 0 {
		return nil, errors.New("BESAID_OIDC_REDIRECT_URIS krävs")
	}
	return &besaidOIDC{issuer: issuer, clientID: clientID, secret: secret, redirects: list,
		hc: &http.Client{Timeout: 60 * time.Second}, now: time.Now,
		flows: map[string]*besaidFlow{}, handoffs: map[string]besaidHand{}}, nil
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func randB64(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b64url(b)
}

// redirectFor väljer den registrerade adressen för värden som webbläsaren använder,
// så att sessionen hamnar i samma ursprung som admin-sidan.
func (b *besaidOIDC) redirectFor(r *http.Request) (string, bool) {
	for _, u := range b.redirects {
		if p, err := url.Parse(u); err == nil && strings.EqualFold(p.Host, r.Host) {
			return u, true
		}
	}
	return "", false
}

func (b *besaidOIDC) getJSON(u string, out any) error {
	resp, err := b.hc.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s svarade %d", u, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

// discovery hämtar och cachar providerns konfiguration (en timme).
func (b *besaidOIDC) discovery() (*besaidDiscovery, error) {
	b.mu.Lock()
	if b.disc != nil && b.now().Sub(b.discAt) < time.Hour {
		d := b.disc
		b.mu.Unlock()
		return d, nil
	}
	b.mu.Unlock()
	var d besaidDiscovery
	if err := b.getJSON(b.issuer+"/.well-known/openid-configuration", &d); err != nil {
		return nil, err
	}
	if d.Issuer != b.issuer {
		return nil, errors.New("discovery: fel issuer")
	}
	for _, e := range []string{d.AuthorizationEndpoint, d.TokenEndpoint, d.JWKSURI} {
		if !strings.HasPrefix(e, "https://") {
			return nil, errors.New("discovery: ändpunkterna måste vara https")
		}
	}
	b.mu.Lock()
	b.disc, b.discAt = &d, b.now()
	b.mu.Unlock()
	return &d, nil
}

// key ger RSA-nyckeln för kid. Okänt kid hämtar JWKS igen, högst en gång per minut.
func (b *besaidOIDC) key(kid string) (*rsa.PublicKey, error) {
	b.mu.Lock()
	k, ok := b.keys[kid]
	fresh := b.keys != nil && b.now().Sub(b.keysAt) < time.Minute
	stale := b.keys == nil || b.now().Sub(b.keysAt) > time.Hour
	b.mu.Unlock()
	if ok && !stale {
		return k, nil
	}
	if !ok && fresh {
		return nil, errors.New("okänd nyckel (kid)")
	}
	d, err := b.discovery()
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Alg string `json:"alg"`
			Use string `json:"use"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := b.getJSON(d.JWKSURI, &set); err != nil {
		return nil, err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, j := range set.Keys {
		if j.Kty != "RSA" || (j.Alg != "" && j.Alg != "RS256") || (j.Use != "" && j.Use != "sig") || j.Kid == "" {
			continue // t.ex. ML-DSA-65-nyckeln (AKP), som Go 1.25 inte kan kontrollera
		}
		n, err1 := base64.RawURLEncoding.DecodeString(j.N)
		e, err2 := base64.RawURLEncoding.DecodeString(j.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 || pub.E < 3 {
			continue
		}
		keys[j.Kid] = pub
	}
	b.mu.Lock()
	b.keys, b.keysAt = keys, b.now()
	b.mu.Unlock()
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	return nil, errors.New("okänd nyckel (kid)")
}

type besaidClaims struct {
	Iss           string          `json:"iss"`
	Aud           json.RawMessage `json:"aud"`
	Azp           string          `json:"azp"`
	Exp           int64           `json:"exp"`
	Iat           int64           `json:"iat"`
	Nonce         string          `json:"nonce"`
	Acr           string          `json:"acr"`
	Email         string          `json:"email"`
	EmailVerified bool            `json:"email_verified"`
}

// verifyIDToken kontrollerar signatur (bara RS256), issuer, mottagare, tid,
// nonce, att inloggningen gjordes med nyckeln i telefonen och e-postadressen.
func (b *besaidOIDC) verifyIDToken(tok, nonce string) (*besaidClaims, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, errors.New("ID-token har fel format")
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("ID-token: huvudet")
	}
	var h struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if json.Unmarshal(hb, &h) != nil || h.Alg != "RS256" {
		return nil, errors.New("ID-token: bara RS256 godtas")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("ID-token: signaturen")
	}
	pub, err := b.key(h.Kid)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		return nil, errors.New("ID-token: ogiltig signatur")
	}
	cb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("ID-token: innehållet")
	}
	var c besaidClaims
	if err := json.Unmarshal(cb, &c); err != nil {
		return nil, errors.New("ID-token: innehållet")
	}
	now := b.now()
	switch {
	case c.Iss != b.issuer:
		return nil, errors.New("ID-token: fel issuer")
	case !audienceIs(c.Aud, b.clientID) || (c.Azp != "" && c.Azp != b.clientID):
		return nil, errors.New("ID-token: fel mottagare")
	case now.After(time.Unix(c.Exp, 0).Add(besaidSkew)):
		return nil, errors.New("ID-token: har gått ut")
	case time.Unix(c.Iat, 0).After(now.Add(besaidSkew)) || now.Sub(time.Unix(c.Iat, 0)) > besaidFlowTTL:
		return nil, errors.New("ID-token: fel utfärdandetid")
	case nonce == "" || !hmac.Equal([]byte(c.Nonce), []byte(nonce)):
		return nil, errors.New("ID-token: fel nonce")
	case c.Acr != besaidACR:
		return nil, errors.New("ID-token: inloggningen gjordes inte med BesaID-nyckeln")
	case c.Email == "" || !c.EmailVerified:
		return nil, errors.New("ID-token: e-postadressen saknas eller är inte verifierad")
	}
	return &c, nil
}

func audienceIs(raw json.RawMessage, id string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == id
	}
	var many []string
	return json.Unmarshal(raw, &many) == nil && len(many) == 1 && many[0] == id
}

// exchange växlar koden mot token (client_secret_basic och PKCE).
func (b *besaidOIDC) exchange(code, redirect, verifier string) (string, error) {
	d, err := b.discovery()
	if err != nil {
		return "", err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect}, "code_verifier": {verifier}}
	req, err := http.NewRequest(http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(b.clientID), url.QueryEscape(b.secret))
	resp, err := b.hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out)
	if resp.StatusCode != http.StatusOK || out.IDToken == "" {
		return "", fmt.Errorf("token: %d %s", resp.StatusCode, out.Error)
	}
	return out.IDToken, nil
}

// pruneLocked tar bort utgångna flöden och engångs-id:n. Anropas med b.mu låst.
func (b *besaidOIDC) pruneLocked(now time.Time) {
	for k, f := range b.flows {
		if now.After(f.exp) {
			delete(b.flows, k)
		}
	}
	for k, h := range b.handoffs {
		if now.After(h.exp) {
			delete(b.handoffs, k)
		}
	}
}

// besaidFail skickar tillbaka till admin-sidan med en felkod (inga detaljer i adressen).
func besaidFail(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/admin.html#besaid_error="+code, http.StatusSeeOther)
}

func (s *server) handleBesaidStart(w http.ResponseWriter, r *http.Request) {
	b := s.besaid
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method", "Använd GET.")
		return
	}
	if !s.allowN("besaidstart:"+s.hashIP(s.clientIP(r)), 30, time.Hour) {
		besaidFail(w, r, "rate")
		return
	}
	redirect, ok := b.redirectFor(r)
	if !ok {
		log.Printf("besaid: ingen registrerad redirect-adress för värden %q", r.Host)
		besaidFail(w, r, "config")
		return
	}
	d, err := b.discovery()
	if err != nil {
		log.Printf("besaid: discovery: %v", err)
		besaidFail(w, r, "unavailable")
		return
	}
	state, nonce, verifier, bind := randB64(32), randB64(32), randB64(32), randB64(32)
	now := b.now()
	b.mu.Lock()
	b.pruneLocked(now)
	if len(b.flows) >= besaidMaxFlows {
		b.mu.Unlock()
		besaidFail(w, r, "rate")
		return
	}
	b.flows[state] = &besaidFlow{nonce: nonce, verifier: verifier, redirect: redirect, bind: bind, exp: now.Add(besaidFlowTTL)}
	b.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: besaidCookie, Value: bind, Path: "/admin/api/besaid/", MaxAge: int(besaidFlowTTL.Seconds()),
		HttpOnly: true, Secure: strings.HasPrefix(redirect, "https://"), SameSite: http.SameSiteLaxMode})
	ch := sha256.Sum256([]byte(verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {b.clientID}, "redirect_uri": {redirect}, "scope": {"openid email"},
		"state": {state}, "nonce": {nonce}, "code_challenge": {b64url(ch[:])}, "code_challenge_method": {"S256"}}
	http.Redirect(w, r, d.AuthorizationEndpoint+"?"+q.Encode(), http.StatusSeeOther)
}

func (s *server) handleBesaidCallback(w http.ResponseWriter, r *http.Request) {
	b := s.besaid
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method", "Använd GET.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: besaidCookie, Value: "", Path: "/admin/api/besaid/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	if !s.allowN("besaidcb:"+s.hashIP(s.clientIP(r)), 30, time.Hour) {
		besaidFail(w, r, "rate")
		return
	}
	q := r.URL.Query()
	state := q.Get("state")
	now := b.now()
	b.mu.Lock()
	f, ok := b.flows[state]
	delete(b.flows, state) // varje flöde används en gång
	b.mu.Unlock()
	c, err := r.Cookie(besaidCookie)
	if !ok || now.After(f.exp) || err != nil || !hmac.Equal([]byte(c.Value), []byte(f.bind)) {
		besaidFail(w, r, "expired")
		return
	}
	if q.Get("error") != "" {
		besaidFail(w, r, "denied")
		return
	}
	tok, err := b.exchange(q.Get("code"), f.redirect, f.verifier)
	if err != nil {
		log.Printf("besaid: kodväxling: %v", err)
		besaidFail(w, r, "unavailable")
		return
	}
	claims, err := b.verifyIDToken(tok, f.nonce)
	if err != nil {
		log.Printf("besaid: %v", err)
		besaidFail(w, r, "invalid")
		return
	}
	email := strings.ToLower(strings.TrimSpace(claims.Email))
	if !s.isAdminEmail(email) {
		s.record(s.roleEntry(r, roleAdmin, email, "", "login-besaid-denied"))
		besaidFail(w, r, "not_admin")
		return
	}
	id := randB64(32)
	b.mu.Lock()
	b.handoffs[id] = besaidHand{email: email, exp: now.Add(besaidHandoff)}
	b.mu.Unlock()
	http.Redirect(w, r, "/admin.html#besaid="+id, http.StatusSeeOther)
}

func (s *server) handleBesaidFinish(w http.ResponseWriter, r *http.Request) {
	b := s.besaid
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method", "Använd POST.")
		return
	}
	if !sameOrigin(r) {
		writeErr(w, http.StatusForbidden, "origin", "Otillåtet ursprung.")
		return
	}
	if !s.allowN("besaidfin:"+s.hashIP(s.clientIP(r)), 30, time.Hour) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "För många försök. Försök igen senare.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512)
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "Ogiltig begäran.")
		return
	}
	now := b.now()
	b.mu.Lock()
	h, ok := b.handoffs[body.ID]
	delete(b.handoffs, body.ID)
	b.mu.Unlock()
	if !ok || now.After(h.exp) || !s.isAdminEmail(h.email) {
		writeErr(w, http.StatusBadRequest, "besaid_expired", "Inloggningen med BesaID har gått ut. Försök igen.")
		return
	}
	s.record(s.roleEntry(r, roleAdmin, h.email, "", "login-besaid"))
	writeJSON(w, http.StatusOK, s.fullSession(roleAdmin, h.email))
}
