package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- Test-PKI: Användar-CA, e-tjänstens certifikat och en användare ----

type testPKI struct {
	ca       *x509.Certificate
	caKey    *mldsa.PrivateKey
	rpCert   *x509.Certificate
	rpKey    *mldsa.PrivateKey
	userCert *x509.Certificate
	userKey  *mldsa.PrivateKey
}

func mlKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mkCert(t *testing.T, tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl.SerialNumber = serial
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newCA(t *testing.T, cn string) (*x509.Certificate, *mldsa.PrivateKey) {
	k := mlKey(t)
	now := time.Now()
	c := mkCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: cn}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(5, 0, 0),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true}, nil, k.Public(), k)
	return c, k
}

func userTmpl(email string) *x509.Certificate {
	now := time.Now()
	return &x509.Certificate{Subject: pkix.Name{CommonName: email}, EmailAddresses: []string{email},
		NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	p := &testPKI{}
	p.ca, p.caKey = newCA(t, "Test User CA")
	rpca, rpcaKey := newCA(t, "Test RP CA")
	p.rpKey = mlKey(t)
	now := time.Now()
	p.rpCert = mkCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: "CBOM"}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, rpca, p.rpKey.Public(), rpcaKey)
	p.userKey = mlKey(t)
	p.userCert = mkCert(t, userTmpl("admin@x.se"), p.ca, p.userKey.Public(), p.caKey)
	return p
}

func certPEM(c ...*x509.Certificate) string {
	var b strings.Builder
	for _, x := range c {
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: x.Raw}))
	}
	return b.String()
}

func keyPEM(t *testing.T, k crypto.Signer) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// completion bygger ett resultat som BesaID-appen skulle skriva under.
func (p *testPKI) completion(t *testing.T, ref string, cert *x509.Certificate, key crypto.Signer, mod func(*besaidPayload)) *besaidCompletion {
	t.Helper()
	pl := besaidPayload{OrderRef: ref, Type: "auth", RPName: "CBOM", Nonce: "n1",
		UserVisibleDataHash: besaidHash(base64.StdEncoding.EncodeToString([]byte(besaidText))), Ts: time.Now().UnixMilli()}
	if mod != nil {
		mod(&pl)
	}
	raw, _ := json.Marshal(pl)
	sig, err := key.Sign(rand.Reader, append([]byte("EID-app-v1\n"), raw...), &mldsa.Options{})
	if err != nil {
		t.Fatal(err)
	}
	c := &besaidCompletion{User: map[string]string{"email": cert.EmailAddresses[0]}, Certificate: base64.StdEncoding.EncodeToString(cert.Raw)}
	c.Signature.Algorithm = "ML-DSA-65"
	c.Signature.Payload = base64.StdEncoding.EncodeToString(raw)
	c.Signature.Value = base64.StdEncoding.EncodeToString(sig)
	return c
}

// ---- Falsk orderserver: kontrollerar e-tjänstens underskrift på varje anrop ----

type fakeOrderServer struct {
	srv        *httptest.Server
	rpPub      *mldsa.PublicKey
	mu         sync.Mutex
	auth       map[string]string
	collect    besaidCollect
	revoked    bool
	revFail    bool
	authFail   bool
	unsigned   int
	cancelled  bool
	revocation int
}

func newFakeOrderServer(t *testing.T, p *testPKI) *fakeOrderServer {
	t.Helper()
	f := &fakeOrderServer{rpPub: p.rpKey.Public().(*mldsa.PublicKey)}
	f.collect = besaidCollect{OrderRef: "o1", Status: besaidStatusWait, HintCode: "outstandingTransaction"}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		der, err1 := base64.StdEncoding.DecodeString(r.Header.Get(besaidHdrCert))
		sig, err2 := base64.StdEncoding.DecodeString(r.Header.Get(besaidHdrSig))
		ts := r.Header.Get(besaidHdrTS)
		if err1 != nil || err2 != nil || string(der) != string(p.rpCert.Raw) ||
			mldsa.Verify(f.rpPub, besaidSigningInput(r.Method, r.URL.Path, ts, body), sig, nil) != nil {
			f.mu.Lock()
			f.unsigned++
			f.mu.Unlock()
			http.Error(w, `{"error":"unauthorized"}`, 401)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.URL.Path {
		case "/rp/v1/auth":
			if f.authFail {
				http.Error(w, "nere", 503)
				return
			}
			_ = json.Unmarshal(body, &f.auth)
			writeJSON(w, 200, besaidStart{OrderRef: "o1", AutoStartToken: "at", QRStartToken: "qt", QRStartSecret: "qs"})
		case "/rp/v1/collect":
			writeJSON(w, 200, f.collect)
		case "/rp/v1/revocation":
			f.revocation++
			if f.revFail {
				http.Error(w, "nere", 503)
				return
			}
			writeJSON(w, 200, obj{"orderRef": "o1", "revoked": f.revoked})
		case "/rp/v1/cancel":
			f.cancelled = true
			writeJSON(w, 200, obj{})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeOrderServer) complete(c *besaidCompletion) {
	f.mu.Lock()
	f.collect = besaidCollect{OrderRef: "o1", Status: besaidStatusDone, CompletionData: c}
	f.mu.Unlock()
}

type rpEnv struct {
	s *server
	p *testPKI
	f *fakeOrderServer
}

func newRPEnv(t *testing.T) *rpEnv {
	t.Helper()
	p := newTestPKI(t)
	f := newFakeOrderServer(t, p)
	s := newTestServer()
	s.cfg.adminEmails = []string{"admin@x.se"}
	s.cfg.retentionDays = 30
	b, err := newBesaidRP(f.srv.URL, certPEM(p.rpCert), keyPEM(t, p.rpKey), certPEM(p.ca), time.Now())
	if err != nil || b == nil {
		t.Fatalf("konfiguration: %v", err)
	}
	b.hc = f.srv.Client()
	s.besaidRP = b
	return &rpEnv{s: s, p: p, f: f}
}

func (e *rpEnv) post(h http.HandlerFunc, path, body string) (int, map[string]any) {
	req := httptest.NewRequest("POST", "https://cbom.example"+path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	h(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (e *rpEnv) start(t *testing.T) string {
	t.Helper()
	code, out := e.post(e.s.handleBesaidRPStart, "/admin/api/besaidrp/start", "{}")
	id, _ := out["id"].(string)
	if code != 200 || len(id) < 32 {
		t.Fatalf("start: %d %v", code, out)
	}
	return id
}

func (e *rpEnv) status(t *testing.T, id string) map[string]any {
	t.Helper()
	code, out := e.post(e.s.handleBesaidRPStatus, "/admin/api/besaidrp/status", `{"id":"`+id+`"}`)
	if code != 200 {
		t.Fatalf("status: %d %v", code, out)
	}
	return out
}

func TestBesaidRPLogin(t *testing.T) {
	e := newRPEnv(t)
	id := e.start(t)
	// Vår text och användarens IP skickades till BesaID, signerat med vår nyckel.
	e.f.mu.Lock()
	auth := e.f.auth
	e.f.mu.Unlock()
	if auth["userVisibleData"] != base64.StdEncoding.EncodeToString([]byte(besaidText)) || auth["endUserIp"] == "" {
		t.Fatalf("auth: %v", auth)
	}

	// QR-koden räknas fram på servern.
	rec := httptest.NewRecorder()
	e.s.handleBesaidRPQR(rec, httptest.NewRequest("GET", "https://cbom.example/admin/api/besaidrp/qr?id="+url.QueryEscape(id), nil))
	var qr struct {
		QR string `json:"qr"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &qr)
	if rec.Code != 200 || (qr.QR != besaidQRData("qt", "qs", 0) && qr.QR != besaidQRData("qt", "qs", 1)) {
		t.Fatalf("qr: %d %q", rec.Code, qr.QR)
	}
	if strings.Contains(rec.Body.String(), `"qs"`) || strings.Contains(rec.Body.String(), "qrStartSecret") {
		t.Fatal("hemligheten skickades till webbläsaren")
	}

	if out := e.status(t, id); out["status"] != "pending" || out["message"] != "Öppna BesaID-appen och skanna QR-koden." {
		t.Fatalf("pending: %v", out)
	}
	e.f.complete(e.p.completion(t, "o1", e.p.userCert, e.p.userKey, nil))
	out := e.status(t, id)
	tok, _ := out["token"].(string)
	if out["status"] != "complete" || out["email"] != "admin@x.se" {
		t.Fatalf("complete: %v", out)
	}
	if ss, ok := e.s.checkSession(tok, roleAdmin); !ok || ss.Email != "admin@x.se" {
		t.Fatal("ingen adminsession")
	}
	e.f.mu.Lock()
	revs, unsigned := e.f.revocation, e.f.unsigned
	e.f.mu.Unlock()
	if revs != 1 || unsigned != 0 {
		t.Fatalf("spärrkontroller=%d osignerade=%d", revs, unsigned)
	}
	// Resultatet kan inte användas igen.
	if out := e.status(t, id); out["status"] != "failed" || out["token"] != nil {
		t.Fatalf("igen: %v", out)
	}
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

func TestBesaidRPRejected(t *testing.T) {
	cases := map[string]struct {
		mk   func(t *testing.T, e *rpEnv) *besaidCompletion
		want string
	}{
		"annan order": {func(t *testing.T, e *rpEnv) *besaidCompletion {
			return e.p.completion(t, "o2", e.p.userCert, e.p.userKey, nil)
		}, "Inloggningen med BesaID kunde inte kontrolleras."},
		"underskrift i stället för legitimering": {func(t *testing.T, e *rpEnv) *besaidCompletion {
			return e.p.completion(t, "o1", e.p.userCert, e.p.userKey, func(p *besaidPayload) { p.Type = "sign" })
		}, "Inloggningen med BesaID kunde inte kontrolleras."},
		"annan e-tjänst": {func(t *testing.T, e *rpEnv) *besaidCompletion {
			return e.p.completion(t, "o1", e.p.userCert, e.p.userKey, func(p *besaidPayload) { p.RPName = "Annan" })
		}, "Inloggningen med BesaID kunde inte kontrolleras."},
		"annan text": {func(t *testing.T, e *rpEnv) *besaidCompletion {
			return e.p.completion(t, "o1", e.p.userCert, e.p.userKey, func(p *besaidPayload) { p.UserVisibleDataHash = besaidHash("eA==") })
		}, "Inloggningen med BesaID kunde inte kontrolleras."},
		"fel nyckel": {func(t *testing.T, e *rpEnv) *besaidCompletion {
			return e.p.completion(t, "o1", e.p.userCert, mlKey(t), nil)
		}, "Inloggningen med BesaID kunde inte kontrolleras."},
		"ändrat innehåll": {func(t *testing.T, e *rpEnv) *besaidCompletion {
			c := e.p.completion(t, "o1", e.p.userCert, e.p.userKey, nil)
			raw, _ := base64.StdEncoding.DecodeString(c.Signature.Payload)
			c.Signature.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"n1"`, `"n2"`, 1)))
			return c
		}, "Inloggningen med BesaID kunde inte kontrolleras."},
		"annan algoritm": {func(t *testing.T, e *rpEnv) *besaidCompletion {
			c := e.p.completion(t, "o1", e.p.userCert, e.p.userKey, nil)
			c.Signature.Algorithm = "ES256"
			return c
		}, "Inloggningen med BesaID kunde inte kontrolleras."},
		"annan CA": {func(t *testing.T, e *rpEnv) *besaidCompletion {
			ca, caKey := newCA(t, "Falsk CA")
			k := mlKey(t)
			return e.p.completion(t, "o1", mkCert(t, userTmpl("admin@x.se"), ca, k.Public(), caKey), k, nil)
		}, "Inloggningen med BesaID kunde inte kontrolleras."},
		"utgånget certifikat": {func(t *testing.T, e *rpEnv) *besaidCompletion {
			tmpl := userTmpl("admin@x.se")
			tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour)
			k := mlKey(t)
			return e.p.completion(t, "o1", mkCert(t, tmpl, e.p.ca, k.Public(), e.p.caKey), k, nil)
		}, "Inloggningen med BesaID kunde inte kontrolleras."},
		"användardata matchar inte": {func(t *testing.T, e *rpEnv) *besaidCompletion {
			c := e.p.completion(t, "o1", e.p.userCert, e.p.userKey, nil)
			c.User["email"] = "annan@x.se"
			return c
		}, "Inloggningen med BesaID kunde inte kontrolleras."},
		"hybrid utan EC-underskrift": {func(t *testing.T, e *rpEnv) *besaidCompletion {
			ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			h, _ := besaidKeyHash(&ec.PublicKey)
			tmpl := userTmpl("admin@x.se")
			u, _ := url.Parse(besaidURIECKey + h)
			tmpl.URIs = []*url.URL{u}
			k := mlKey(t)
			return e.p.completion(t, "o1", mkCert(t, tmpl, e.p.ca, k.Public(), e.p.caKey), k, func(p *besaidPayload) { p.ECKey = h })
		}, "Inloggningen med BesaID kunde inte kontrolleras."},
		"oväntad EC-underskrift": {func(t *testing.T, e *rpEnv) *besaidCompletion {
			c := e.p.completion(t, "o1", e.p.userCert, e.p.userKey, nil)
			c.ECSignature = "AAAA"
			return c
		}, "Inloggningen med BesaID kunde inte kontrolleras."},
		"inte administratör": {func(t *testing.T, e *rpEnv) *besaidCompletion {
			k := mlKey(t)
			return e.p.completion(t, "o1", mkCert(t, userTmpl("eve@x.se"), e.p.ca, k.Public(), e.p.caKey), k, nil)
		}, "BesaID-kontot är inte upplagt som administratör."},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			e := newRPEnv(t)
			id := e.start(t)
			e.f.complete(c.mk(t, e))
			out := e.status(t, id)
			if out["status"] != "failed" || out["message"] != c.want || out["token"] != nil {
				t.Fatalf("%v", out)
			}
		})
	}

	revCases := map[string]func(f *fakeOrderServer){
		"spärrat":              func(f *fakeOrderServer) { f.revoked = true },
		"spärrkontrollen nere": func(f *fakeOrderServer) { f.revFail = true },
	}
	for name, mod := range revCases {
		t.Run(name, func(t *testing.T) {
			e := newRPEnv(t)
			id := e.start(t)
			e.f.mu.Lock()
			mod(e.f)
			e.f.mu.Unlock()
			e.f.complete(e.p.completion(t, "o1", e.p.userCert, e.p.userKey, nil))
			if out := e.status(t, id); out["status"] != "failed" || out["message"] != "BesaID-certifikatet är spärrat eller kunde inte kontrolleras." || out["token"] != nil {
				t.Fatalf("%v", out)
			}
		})
	}

	t.Run("avbrutet i appen", func(t *testing.T) {
		e := newRPEnv(t)
		id := e.start(t)
		e.f.mu.Lock()
		e.f.collect = besaidCollect{OrderRef: "o1", Status: "failed", HintCode: besaidHintCancel}
		e.f.mu.Unlock()
		if out := e.status(t, id); out["status"] != "failed" || out["message"] != "Inloggningen avbröts i BesaID-appen." {
			t.Fatalf("%v", out)
		}
	})
	t.Run("okänt id", func(t *testing.T) {
		e := newRPEnv(t)
		if out := e.status(t, "påhittat"); out["status"] != "failed" {
			t.Fatalf("%v", out)
		}
		rec := httptest.NewRecorder()
		e.s.handleBesaidRPQR(rec, httptest.NewRequest("GET", "https://cbom.example/admin/api/besaidrp/qr?id=påhittat", nil))
		if rec.Code != 404 {
			t.Fatalf("qr: %d", rec.Code)
		}
	})
	t.Run("annat ursprung", func(t *testing.T) {
		e := newRPEnv(t)
		for _, h := range []http.HandlerFunc{e.s.handleBesaidRPStart, e.s.handleBesaidRPStatus, e.s.handleBesaidRPCancel} {
			req := httptest.NewRequest("POST", "https://cbom.example/admin/api/besaidrp/x", strings.NewReader(`{"id":"x"}`))
			req.Header.Set("Origin", "https://evil.example")
			rec := httptest.NewRecorder()
			h(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%d", rec.Code)
			}
		}
	})
	t.Run("BesaID nere", func(t *testing.T) {
		e := newRPEnv(t)
		e.f.authFail = true
		if code, out := e.post(e.s.handleBesaidRPStart, "/admin/api/besaidrp/start", "{}"); code != http.StatusBadGateway || out["id"] != nil {
			t.Fatalf("%d %v", code, out)
		}
	})
	t.Run("avbryt", func(t *testing.T) {
		e := newRPEnv(t)
		id := e.start(t)
		if code, _ := e.post(e.s.handleBesaidRPCancel, "/admin/api/besaidrp/cancel", `{"id":"`+id+`"}`); code != 200 {
			t.Fatalf("cancel: %d", code)
		}
		e.f.mu.Lock()
		cancelled := e.f.cancelled
		e.f.mu.Unlock()
		if !cancelled {
			t.Fatal("ordern avbröts inte hos BesaID")
		}
		e.f.complete(e.p.completion(t, "o1", e.p.userCert, e.p.userKey, nil))
		if out := e.status(t, id); out["status"] != "failed" {
			t.Fatalf("efter avbryt: %v", out)
		}
	})
}

func TestBesaidRPConfig(t *testing.T) {
	if b, err := newBesaidRP("", "", "", "", time.Now()); b != nil || err != nil {
		t.Fatal("tom konfiguration ska stänga av funktionen")
	}
	p := newTestPKI(t)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecCert := mkCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: "CBOM"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0)}, nil, &ec.PublicKey, ec)
	u, cert, key, ca := "https://besaid.example", certPEM(p.rpCert), keyPEM(t, p.rpKey), certPEM(p.ca)
	bad := map[string][4]string{
		"http":            {"http://besaid.example", cert, key, ca},
		"utan nyckel":     {u, cert, "", ca},
		"fel nyckel":      {u, cert, keyPEM(t, mlKey(t)), ca},
		"ECDSA":           {u, certPEM(ecCert), keyPEM(t, ec), ca},
		"CA saknas":       {u, cert, key, ""},
		"CA är inte CA":   {u, cert, key, certPEM(p.userCert)},
		"utan certifikat": {u, "", key, ca},
	}
	for name, c := range bad {
		if _, err := newBesaidRP(c[0], c[1], c[2], c[3], time.Now()); err == nil {
			t.Errorf("%s: borde avvisas", name)
		}
	}
	if _, err := newBesaidRP(u, cert, key, ca, time.Now().AddDate(2, 0, 0)); err == nil {
		t.Error("utgånget certifikat borde avvisas")
	}
	b, err := newBesaidRP(u+"/", cert, key, ca, time.Now())
	if err != nil || b.name != "CBOM" || b.baseURL != u {
		t.Fatalf("%v %+v", err, b)
	}
}
