package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeBesaid är en minimal OIDC-provider som beter sig som besaid-oidc.
type fakeBesaid struct {
	srv  *httptest.Server
	key  *rsa.PrivateKey
	kid  string
	mu   sync.Mutex
	mod  func(h, c map[string]any) // ändrar huvud och innehåll i nästa ID-token
	sign *rsa.PrivateKey           // nil = key
	form url.Values
	user string
	pass string
}

var testRSAKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

func newFakeBesaid(t *testing.T) *fakeBesaid {
	t.Helper()
	f := &fakeBesaid{key: testRSAKey(), kid: "k1"}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := f.srv.URL
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			writeJSON(w, 200, obj{"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token", "jwks_uri": base + "/jwks"})
		case "/jwks":
			writeJSON(w, 200, obj{"keys": []obj{
				{"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq", "pub": "AAAA"},
				{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": f.kid,
					"n": base64.RawURLEncoding.EncodeToString(f.key.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(f.key.E)).Bytes())},
			}})
		case "/token":
			_ = r.ParseForm()
			u, p, _ := r.BasicAuth()
			f.mu.Lock()
			f.form, f.user, f.pass = r.PostForm, u, p
			f.mu.Unlock()
			if r.PostForm.Get("code") != "kod-1" {
				writeJSON(w, 400, obj{"error": "invalid_grant"})
				return
			}
			writeJSON(w, 200, obj{"id_token": f.idToken(), "token_type": "Bearer"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// nonce sätts av testet innan kodväxlingen (providern minns den i verkligheten).
var fakeNonce sync.Map

func (f *fakeBesaid) idToken() string {
	now := time.Now()
	n, _ := fakeNonce.Load(f)
	h := map[string]any{"alg": "RS256", "kid": f.kid, "typ": "JWT"}
	c := map[string]any{"iss": f.srv.URL, "aud": "cbom", "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
		"nonce": n, "acr": besaidACR, "amr": []string{"hwk", "pin"}, "email": "Admin@x.se", "email_verified": true, "sub": "abc"}
	f.mu.Lock()
	mod, signer := f.mod, f.sign
	f.mu.Unlock()
	if mod != nil {
		mod(h, c)
	}
	if signer == nil {
		signer = f.key
	}
	hb, _ := json.Marshal(h)
	cb, _ := json.Marshal(c)
	in := b64url(hb) + "." + b64url(cb)
	sum := sha256.Sum256([]byte(in))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, signer, crypto.SHA256, sum[:])
	return in + "." + b64url(sig)
}

type besaidEnv struct {
	s *server
	f *fakeBesaid
}

func newBesaidEnv(t *testing.T) *besaidEnv {
	t.Helper()
	f := newFakeBesaid(t)
	s := newTestServer()
	s.cfg.adminEmails = []string{"admin@x.se"}
	s.cfg.retentionDays = 30
	b, err := newBesaidOIDC(f.srv.URL, "cbom", "hemlig", "https://cbom.example/admin/api/besaid/callback")
	if err != nil || b == nil {
		t.Fatalf("konfiguration: %v", err)
	}
	b.hc = f.srv.Client()
	s.besaid = b
	return &besaidEnv{s: s, f: f}
}

// start returnerar state, nonce och kakan som /start satte.
func (e *besaidEnv) start(t *testing.T) (string, string, *http.Cookie) {
	t.Helper()
	rec := httptest.NewRecorder()
	e.s.handleBesaidStart(rec, httptest.NewRequest("GET", "https://cbom.example/admin/api/besaid/start", nil))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("start: %d", rec.Code)
	}
	u, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || !strings.HasPrefix(u.String(), e.f.srv.URL+"/authorize?") {
		t.Fatalf("start: %q", rec.Header().Get("Location"))
	}
	q := u.Query()
	if q.Get("client_id") != "cbom" || q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 ||
		q.Get("redirect_uri") != "https://cbom.example/admin/api/besaid/callback" || q.Get("response_type") != "code" {
		t.Fatalf("authorize-parametrar: %v", q)
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == besaidCookie {
			cookie = c
		}
	}
	if cookie == nil || !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("kakan: %+v", cookie)
	}
	fakeNonce.Store(e.f, q.Get("nonce"))
	return q.Get("state"), q.Get("nonce"), cookie
}

func (e *besaidEnv) callback(t *testing.T, query string, cookie *http.Cookie) string {
	t.Helper()
	req := httptest.NewRequest("GET", "https://cbom.example/admin/api/besaid/callback?"+query, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	e.s.handleBesaidCallback(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("callback: %d %s", rec.Code, rec.Body)
	}
	return rec.Header().Get("Location")
}

func (e *besaidEnv) finish(id string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "https://cbom.example/admin/api/besaid/finish", strings.NewReader(`{"id":"`+id+`"}`))
	rec := httptest.NewRecorder()
	e.s.handleBesaidFinish(rec, req)
	return rec
}

func TestBesaidLogin(t *testing.T) {
	e := newBesaidEnv(t)
	state, _, cookie := e.start(t)
	loc := e.callback(t, url.Values{"code": {"kod-1"}, "state": {state}}.Encode(), cookie)
	if !strings.HasPrefix(loc, "/admin.html#besaid=") {
		t.Fatalf("callback: %q", loc)
	}
	// Klienten autentiserade sig och skickade PKCE-verifieraren.
	e.f.mu.Lock()
	form, user, pass := e.f.form, e.f.user, e.f.pass
	e.f.mu.Unlock()
	if user != "cbom" || pass != "hemlig" || len(form.Get("code_verifier")) != 43 || form.Get("redirect_uri") != "https://cbom.example/admin/api/besaid/callback" {
		t.Fatalf("kodväxling: %q %q %v", user, pass, form)
	}
	id := strings.TrimPrefix(loc, "/admin.html#besaid=")
	rec := e.finish(id)
	if rec.Code != 200 {
		t.Fatalf("finish: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Token string `json:"token"`
		Email string `json:"email"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if ss, ok := e.s.checkSession(out.Token, roleAdmin); !ok || ss.Email != "admin@x.se" || out.Email != "admin@x.se" {
		t.Fatalf("session: %+v %v", out, ok)
	}
	// Engångs-id:t och state kan inte användas igen.
	if rec := e.finish(id); rec.Code != 400 {
		t.Fatalf("finish igen: %d", rec.Code)
	}
	if loc := e.callback(t, url.Values{"code": {"kod-1"}, "state": {state}}.Encode(), cookie); loc != "/admin.html#besaid_error=expired" {
		t.Fatalf("callback igen: %q", loc)
	}
	// Inloggningen syns i adminloggen.
	found := false
	for _, h := range e.s.hist {
		if h.Event == "admin" && h.Result == "login-besaid" && h.Email == "admin@x.se" {
			found = true
		}
	}
	if !found {
		t.Fatal("inloggningen loggades inte")
	}
}

func TestBesaidLoginRejected(t *testing.T) {
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		mod    func(h, c map[string]any)
		signer *rsa.PrivateKey
		want   string
	}{
		"fel nonce":           {mod: func(_, c map[string]any) { c["nonce"] = "annan" }, want: "invalid"},
		"fel mottagare":       {mod: func(_, c map[string]any) { c["aud"] = "annan-app" }, want: "invalid"},
		"flera mottagare":     {mod: func(_, c map[string]any) { c["aud"] = []string{"cbom", "annan"} }, want: "invalid"},
		"fel issuer":          {mod: func(_, c map[string]any) { c["iss"] = "https://evil.example" }, want: "invalid"},
		"utgången":            {mod: func(_, c map[string]any) { c["exp"] = time.Now().Add(-5 * time.Minute).Unix() }, want: "invalid"},
		"gammal":              {mod: func(_, c map[string]any) { c["iat"] = time.Now().Add(-time.Hour).Unix() }, want: "invalid"},
		"utan BesaID-nyckeln": {mod: func(_, c map[string]any) { c["acr"] = "urn:annat" }, want: "invalid"},
		"overifierad e-post":  {mod: func(_, c map[string]any) { c["email_verified"] = false }, want: "invalid"},
		"inte administratör":  {mod: func(_, c map[string]any) { c["email"] = "eve@x.se" }, want: "not_admin"},
		"alg none":            {mod: func(h, _ map[string]any) { h["alg"] = "none" }, want: "invalid"},
		"ML-DSA-65":           {mod: func(h, _ map[string]any) { h["alg"] = "ML-DSA-65"; h["kid"] = "pq" }, want: "invalid"},
		"okänd nyckel":        {mod: func(h, _ map[string]any) { h["kid"] = "okänd" }, want: "invalid"},
		"fel signatur":        {signer: other, want: "invalid"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			e := newBesaidEnv(t)
			e.f.mod, e.f.sign = c.mod, c.signer
			state, _, cookie := e.start(t)
			if loc := e.callback(t, url.Values{"code": {"kod-1"}, "state": {state}}.Encode(), cookie); loc != "/admin.html#besaid_error="+c.want {
				t.Fatalf("callback: %q", loc)
			}
		})
	}

	t.Run("utan kaka", func(t *testing.T) {
		e := newBesaidEnv(t)
		state, _, _ := e.start(t)
		if loc := e.callback(t, url.Values{"code": {"kod-1"}, "state": {state}}.Encode(), nil); loc != "/admin.html#besaid_error=expired" {
			t.Fatalf("callback: %q", loc)
		}
	})
	t.Run("annan webbläsares kaka", func(t *testing.T) {
		e := newBesaidEnv(t)
		state, _, _ := e.start(t)
		_, _, cookie := e.start(t)
		if loc := e.callback(t, url.Values{"code": {"kod-1"}, "state": {state}}.Encode(), cookie); loc != "/admin.html#besaid_error=expired" {
			t.Fatalf("callback: %q", loc)
		}
	})
	t.Run("okänd state", func(t *testing.T) {
		e := newBesaidEnv(t)
		_, _, cookie := e.start(t)
		if loc := e.callback(t, url.Values{"code": {"kod-1"}, "state": {"påhittad"}}.Encode(), cookie); loc != "/admin.html#besaid_error=expired" {
			t.Fatalf("callback: %q", loc)
		}
	})
	t.Run("avbrutet i BesaID", func(t *testing.T) {
		e := newBesaidEnv(t)
		state, _, cookie := e.start(t)
		if loc := e.callback(t, url.Values{"error": {"access_denied"}, "state": {state}}.Encode(), cookie); loc != "/admin.html#besaid_error=denied" {
			t.Fatalf("callback: %q", loc)
		}
	})
	t.Run("fel kod", func(t *testing.T) {
		e := newBesaidEnv(t)
		state, _, cookie := e.start(t)
		if loc := e.callback(t, url.Values{"code": {"fel"}, "state": {state}}.Encode(), cookie); loc != "/admin.html#besaid_error=unavailable" {
			t.Fatalf("callback: %q", loc)
		}
	})
	t.Run("oregistrerad värd", func(t *testing.T) {
		e := newBesaidEnv(t)
		rec := httptest.NewRecorder()
		e.s.handleBesaidStart(rec, httptest.NewRequest("GET", "https://evil.example/admin/api/besaid/start", nil))
		if loc := rec.Header().Get("Location"); loc != "/admin.html#besaid_error=config" {
			t.Fatalf("start: %q", loc)
		}
	})
	t.Run("okänt engångs-id", func(t *testing.T) {
		e := newBesaidEnv(t)
		if rec := e.finish("påhittat"); rec.Code != 400 {
			t.Fatalf("finish: %d", rec.Code)
		}
	})
	t.Run("annat ursprung", func(t *testing.T) {
		e := newBesaidEnv(t)
		req := httptest.NewRequest("POST", "https://cbom.example/admin/api/besaid/finish", strings.NewReader(`{"id":"x"}`))
		req.Header.Set("Origin", "https://evil.example")
		rec := httptest.NewRecorder()
		e.s.handleBesaidFinish(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("finish: %d", rec.Code)
		}
	})
}

func TestBesaidConfig(t *testing.T) {
	if b, err := newBesaidOIDC("", "", "", ""); b != nil || err != nil {
		t.Fatal("tom konfiguration ska stänga av funktionen")
	}
	bad := [][4]string{
		{"http://besaid.example", "c", "s", "https://cbom.example/admin/api/besaid/callback"},
		{"https://besaid.example", "", "s", "https://cbom.example/admin/api/besaid/callback"},
		{"https://besaid.example", "c", "", "https://cbom.example/admin/api/besaid/callback"},
		{"https://besaid.example", "c", "s", ""},
		{"https://besaid.example", "c", "s", "http://cbom.example/admin/api/besaid/callback"},
		{"https://besaid.example", "c", "s", "https://cbom.example/annan"},
		{"https://besaid.example", "c", "s", "https://cbom.example/admin/api/besaid/callback?x=1"},
	}
	for _, c := range bad {
		if _, err := newBesaidOIDC(c[0], c[1], c[2], c[3]); err == nil {
			t.Errorf("borde avvisas: %v", c)
		}
	}
	b, err := newBesaidOIDC("https://besaid.example/", "c", "s", "https://a.example/admin/api/besaid/callback, http://localhost:8080/admin/api/besaid/callback")
	if err != nil || b.issuer != "https://besaid.example" || len(b.redirects) != 2 {
		t.Fatalf("%v %+v", err, b)
	}
}
