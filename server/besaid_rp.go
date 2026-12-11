package main

// Inloggning för administratörer med BesaID direkt mot BesaID:s RP-API, med
// CBOM-analys eget e-tjänstcertifikat (ML-DSA-65). CBOM-analys gör som en
// e-tjänst i BesaID: startar en legitimering, visar den animerade QR-koden,
// hämtar resultatet och kontrollerar det självständigt:
//
//  1. användarens certifikat kedjar till Användar-CA (clientAuth) och gäller nu,
//  2. ML-DSA-65-underskriften över "EID-app-v1\n" + det godkända innehållet,
//  3. att innehållet gäller just den här ordern, är en legitimering, visar
//     vår text och vårt namn (CN i vårt certifikat),
//  4. hybrid: kräver certifikatet EC-bindning krävs även EC-underskriften,
//  5. spärrstatus hos orderservern (fail closed),
//  6. att e-postadressen finns i ADMIN_EMAILS.
//
// BesaID räcker ensam: nyckeln i telefonen och PIN-koden är två faktorer.
//
// Miljövariabler (alla krävs för att slå på funktionen):
//
//	BESAID_SERVER_URL    orderserverns adress (https)
//	BESAID_RP_CERT       e-tjänstcertifikatet (PEM), t.ex. certs/cbom.crt i RP-registret
//	BESAID_RP_KEY        e-tjänstens privata nyckel (PEM, PKCS#8 seed-only)
//	BESAID_USER_CA_CERT  Användar-CA (PEM, ett eller flera certifikat)
//
// Flödet (allt via POST utom QR-koden):
//
//	POST /admin/api/besaidrp/start   {}          -> {id}
//	GET  /admin/api/besaidrp/qr?id=              -> {qr}  (räknas fram här, hemligheten lämnar aldrig servern)
//	POST /admin/api/besaidrp/status  {id}        -> {status, message} och vid klart en adminsession
//	POST /admin/api/besaidrp/cancel  {id}

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	besaidAlgorithm   = "ML-DSA-65"
	rpFlowTTL         = 3 * time.Minute
	rpMaxFlows        = 200
	besaidText        = "Logga in som administratör i CBOM-analys"
	besaidURIECKey    = "urn:besaid:ec-key:sha256:"
	besaidURIPQCKey   = "urn:besaid:pqc-key:sha256:"
	besaidHdrCert     = "X-Eid-Rp-Certificate"
	besaidHdrTS       = "X-Eid-Rp-Timestamp"
	besaidHdrSig      = "X-Eid-Rp-Signature"
	besaidStatusDone  = "complete"
	besaidStatusWait  = "pending"
	besaidStatusFail  = "failed"
	besaidHintSign    = "userSign"
	besaidHintCancel  = "userCancel"
	besaidHintExpired = "expiredTransaction"
)

type besaidRP struct {
	baseURL string
	cert    *x509.Certificate
	key     crypto.Signer
	name    string // CN i vårt certifikat, det namn användaren ser i appen
	userCAs []*x509.Certificate
	hc      *http.Client
	now     func() time.Time

	mu    sync.Mutex
	flows map[string]*rpFlow
}

type rpFlow struct {
	start   besaidStart
	started time.Time
	exp     time.Time
	busy    bool // en kontroll pågår, så att två anrop inte skapar två sessioner
}

type besaidStart struct {
	OrderRef       string `json:"orderRef"`
	AutoStartToken string `json:"autoStartToken"`
	QRStartToken   string `json:"qrStartToken"`
	QRStartSecret  string `json:"qrStartSecret"`
}

type besaidCompletion struct {
	User      map[string]string `json:"user"`
	Signature struct {
		Algorithm string `json:"algorithm"`
		Payload   string `json:"payload"`
		Value     string `json:"value"`
	} `json:"signature"`
	Certificate   string `json:"certificate"`
	ECCertificate string `json:"ecCertificate,omitempty"`
	ECSignature   string `json:"ecSignature,omitempty"`
}

type besaidCollect struct {
	OrderRef       string            `json:"orderRef"`
	Status         string            `json:"status"`
	HintCode       string            `json:"hintCode"`
	CompletionData *besaidCompletion `json:"completionData"`
}

// besaidPayload är det användaren skriver under i appen (api.ApprovePayload i BesaID).
type besaidPayload struct {
	OrderRef            string `json:"orderRef"`
	Type                string `json:"type"`
	RPName              string `json:"rpName"`
	Nonce               string `json:"nonce"`
	UserVisibleDataHash string `json:"userVisibleDataHash"`
	Ts                  int64  `json:"ts"`
	ECKey               string `json:"ecKey,omitempty"`
}

func parseCertsPEM(b []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("inget certifikat i PEM")
	}
	return out, nil
}

func isMLDSA65(pub crypto.PublicKey) bool {
	k, ok := pub.(*mldsa.PublicKey)
	return ok && k.Parameters() == mldsa.MLDSA65()
}

// newBesaidRP läser konfigurationen. nil = funktionen är avstängd.
func newBesaidRP(serverURL, certPEM, keyPEM, caPEM string, now time.Time) (*besaidRP, error) {
	serverURL = strings.TrimRight(strings.TrimSpace(serverURL), "/")
	if serverURL == "" && certPEM == "" && keyPEM == "" && caPEM == "" {
		return nil, nil
	}
	if !strings.HasPrefix(serverURL, "https://") {
		return nil, errors.New("BESAID_SERVER_URL måste börja med https://")
	}
	certs, err := parseCertsPEM([]byte(certPEM))
	if err != nil {
		return nil, fmt.Errorf("BESAID_RP_CERT: %w", err)
	}
	cert := certs[0]
	if !isMLDSA65(cert.PublicKey) {
		return nil, errors.New("BESAID_RP_CERT: nyckeln är inte ML-DSA-65")
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, errors.New("BESAID_RP_CERT: certifikatet gäller inte nu")
	}
	blk, _ := pem.Decode([]byte(keyPEM))
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, errors.New("BESAID_RP_KEY: ska vara en PKCS#8-nyckel (-----BEGIN PRIVATE KEY-----)")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("BESAID_RP_KEY: %w (OpenSSL: openssl pkey -in nyckel.pem -provparam ml-dsa.output_formats=seed-only)", err)
	}
	key, ok := k.(crypto.Signer)
	if !ok || !isMLDSA65(key.Public()) {
		return nil, errors.New("BESAID_RP_KEY: nyckeln är inte ML-DSA-65")
	}
	if pub, ok := cert.PublicKey.(*mldsa.PublicKey); !ok || !pub.Equal(key.Public()) {
		return nil, errors.New("BESAID_RP_KEY hör inte till BESAID_RP_CERT")
	}
	cas, err := parseCertsPEM([]byte(caPEM))
	if err != nil {
		return nil, fmt.Errorf("BESAID_USER_CA_CERT: %w", err)
	}
	for _, ca := range cas {
		if !ca.IsCA {
			return nil, errors.New("BESAID_USER_CA_CERT: certifikatet är inte en CA")
		}
	}
	if cert.Subject.CommonName == "" {
		return nil, errors.New("BESAID_RP_CERT: CN saknas")
	}
	return &besaidRP{baseURL: serverURL, cert: cert, key: key, name: cert.Subject.CommonName, userCAs: cas,
		hc: &http.Client{Timeout: 60 * time.Second}, now: time.Now, flows: map[string]*rpFlow{}}, nil
}

// signingInput är det e-tjänsten skriver under för varje anrop (api.RPSigningInput i BesaID).
func besaidSigningInput(method, path, ts string, body []byte) []byte {
	h := sha256.Sum256(body)
	return []byte("EID-RP-v1\n" + method + "\n" + path + "\n" + ts + "\n" + hex.EncodeToString(h[:]))
}

func (b *besaidRP) post(path string, in, out any) error {
	body, _ := json.Marshal(in)
	req, err := http.NewRequest(http.MethodPost, b.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	ts := strconv.FormatInt(b.now().UnixMilli(), 10)
	sig, err := b.key.Sign(rand.Reader, besaidSigningInput(req.Method, req.URL.Path, ts, body), &mldsa.Options{})
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(besaidHdrCert, base64.StdEncoding.EncodeToString(b.cert.Raw))
	req.Header.Set(besaidHdrTS, ts)
	req.Header.Set(besaidHdrSig, base64.StdEncoding.EncodeToString(sig))
	resp, err := b.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %d", path, resp.StatusCode)
	}
	return json.Unmarshal(rb, out)
}

func besaidHash(b64 string) string {
	h := sha256.Sum256([]byte(b64))
	return hex.EncodeToString(h[:])
}

// qrData är innehållet i den animerade QR-koden: eid.<token>.<sek>.<HMAC-SHA256(secret, sek)>.
func besaidQRData(token, secret string, t int64) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(strconv.FormatInt(t, 10)))
	return "eid." + token + "." + strconv.FormatInt(t, 10) + "." + hex.EncodeToString(m.Sum(nil))
}

func besaidKeyHash(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:]), nil
}

func besaidURI(c *x509.Certificate, prefix string) (string, bool) {
	var found []string
	for _, u := range c.URIs {
		if s := u.String(); strings.HasPrefix(s, prefix) {
			found = append(found, strings.TrimPrefix(s, prefix))
		}
	}
	if len(found) != 1 {
		return "", false
	}
	return found[0], true
}

// verify kontrollerar resultatet själv, utan att lita på orderservern.
// Returnerar e-postadressen (gemener). Spärrstatus kontrolleras separat.
func (b *besaidRP) verify(c *besaidCompletion, orderRef string) (string, error) {
	if c == nil {
		return "", errors.New("inget resultat")
	}
	der, err := base64.StdEncoding.DecodeString(c.Certificate)
	if err != nil {
		return "", errors.New("certifikatet")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", errors.New("certifikatet")
	}
	roots := x509.NewCertPool()
	for _, ca := range b.userCAs {
		roots.AddCert(ca)
	}
	now := b.now()
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return "", fmt.Errorf("certifikatkedjan: %w", err)
	}
	if c.Signature.Algorithm != besaidAlgorithm || !isMLDSA65(cert.PublicKey) {
		return "", errors.New("bara ML-DSA-65 godtas")
	}
	payload, err1 := base64.StdEncoding.DecodeString(c.Signature.Payload)
	sig, err2 := base64.StdEncoding.DecodeString(c.Signature.Value)
	if err1 != nil || err2 != nil {
		return "", errors.New("underskriften har fel format")
	}
	msg := append([]byte("EID-app-v1\n"), payload...)
	if err := mldsa.Verify(cert.PublicKey.(*mldsa.PublicKey), msg, sig, nil); err != nil {
		return "", errors.New("underskriften är ogiltig")
	}
	var p besaidPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return "", errors.New("det godkända innehållet")
	}
	switch {
	case p.OrderRef != orderRef:
		return "", errors.New("underskriften gäller en annan order")
	case p.Type != "auth":
		return "", errors.New("fel typ av godkännande")
	case p.RPName != b.name:
		return "", errors.New("godkännandet gäller en annan e-tjänst")
	case p.UserVisibleDataHash != besaidHash(base64.StdEncoding.EncodeToString([]byte(besaidText))):
		return "", errors.New("fel text i godkännandet")
	}
	// Hybrid: certifikatet och det ML-DSA-signerade innehållet avgör om
	// EC-underskriften krävs, inte servern. EC godtas aldrig ensam.
	if binding, hybrid := besaidURI(cert, besaidURIECKey); hybrid {
		if p.ECKey != binding {
			return "", errors.New("hybridsignaturen saknas i det signerade innehållet")
		}
		ecDER, err1 := base64.StdEncoding.DecodeString(c.ECCertificate)
		ecSig, err2 := base64.StdEncoding.DecodeString(c.ECSignature)
		if err1 != nil || err2 != nil || len(ecDER) == 0 || len(ecSig) == 0 {
			return "", errors.New("EC-underskriften från telefonens hårdvara saknas")
		}
		ecCert, err := x509.ParseCertificate(ecDER)
		if err != nil {
			return "", errors.New("EC-certifikatet")
		}
		ecPub, ok := ecCert.PublicKey.(*ecdsa.PublicKey)
		if !ok || ecPub.Curve != elliptic.P256() {
			return "", errors.New("EC-nyckeln måste vara P-256")
		}
		if _, err := ecCert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			return "", fmt.Errorf("EC-certifikatets kedja: %w", err)
		}
		got, err := besaidKeyHash(ecPub)
		if err != nil || got != binding {
			return "", errors.New("EC-certifikatet hör inte till ML-DSA-certifikatet")
		}
		pqc, err := besaidKeyHash(cert.PublicKey)
		if back, ok := besaidURI(ecCert, besaidURIPQCKey); err != nil || !ok || back != pqc {
			return "", errors.New("EC-certifikatet pekar inte på ML-DSA-nyckeln")
		}
		if !slices.Equal(ecCert.EmailAddresses, cert.EmailAddresses) {
			return "", errors.New("certifikaten har olika identitet")
		}
		h := sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(ecPub, h[:], ecSig) {
			return "", errors.New("EC-underskriften är ogiltig")
		}
	} else if p.ECKey != "" || c.ECCertificate != "" || c.ECSignature != "" {
		return "", errors.New("oväntad EC-underskrift")
	}
	if len(cert.EmailAddresses) != 1 || cert.EmailAddresses[0] == "" || cert.EmailAddresses[0] != c.User["email"] {
		return "", errors.New("användardata matchar inte certifikatet")
	}
	return strings.ToLower(cert.EmailAddresses[0]), nil
}

// revoked frågar orderservern om certifikaten bakom ordern är spärrade.
// Fel räknas som spärrat (fail closed).
func (b *besaidRP) revoked(orderRef string) bool {
	var out struct {
		OrderRef string `json:"orderRef"`
		Revoked  *bool  `json:"revoked"`
	}
	if err := b.post("/rp/v1/revocation", obj{"orderRef": orderRef}, &out); err != nil {
		log.Printf("besaid: spärrkontroll misslyckades, nekar: %v", err)
		return true
	}
	return out.OrderRef != orderRef || out.Revoked == nil || *out.Revoked
}

func (b *besaidRP) pruneLocked(now time.Time) {
	for id, f := range b.flows {
		if now.After(f.exp) {
			delete(b.flows, id)
		}
	}
}

var besaidHints = map[string]string{
	"outstandingTransaction": "Öppna BesaID-appen och skanna QR-koden.",
	besaidHintSign:           "Bekräfta i BesaID-appen.",
	besaidHintCancel:         "Inloggningen avbröts i BesaID-appen.",
	besaidHintExpired:        "Tiden gick ut. Försök igen.",
	"cancelled":              "Inloggningen avbröts eftersom en ny startades.",
}

func readID(w http.ResponseWriter, r *http.Request) (string, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 512)
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "Ogiltig begäran.")
		return "", false
	}
	return body.ID, true
}

func besaidPost(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method", "Använd POST.")
		return false
	}
	if !sameOrigin(r) {
		writeErr(w, http.StatusForbidden, "origin", "Otillåtet ursprung.")
		return false
	}
	return true
}

func (s *server) handleBesaidRPStart(w http.ResponseWriter, r *http.Request) {
	b := s.besaidRP
	if !besaidPost(w, r) {
		return
	}
	if !s.allowN("besaidstart:"+s.hashIP(s.clientIP(r)), 30, time.Hour) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "För många inloggningsförsök med BesaID. Försök igen senare.")
		return
	}
	now := b.now()
	b.mu.Lock()
	b.pruneLocked(now)
	full := len(b.flows) >= rpMaxFlows
	b.mu.Unlock()
	if full {
		writeErr(w, http.StatusServiceUnavailable, "busy", "För många pågående inloggningar. Försök igen om en stund.")
		return
	}
	var st besaidStart
	err := b.post("/rp/v1/auth", obj{"endUserIp": s.clientIP(r), "userVisibleData": base64.StdEncoding.EncodeToString([]byte(besaidText))}, &st)
	if err != nil || st.OrderRef == "" || st.QRStartToken == "" || st.QRStartSecret == "" {
		log.Printf("besaid: start: %v", err)
		writeErr(w, http.StatusBadGateway, "besaid_unavailable", "BesaID svarar inte just nu. Försök igen om en stund.")
		return
	}
	id := newID() + newID()
	started := b.now() // QR-sekunderna räknas från när ordern skapades
	b.mu.Lock()
	b.flows[id] = &rpFlow{start: st, started: started, exp: started.Add(rpFlowTTL)}
	b.mu.Unlock()
	writeJSON(w, http.StatusOK, obj{"id": id, "message": besaidHints["outstandingTransaction"]})
}

func (s *server) rpFlowFor(id string) *rpFlow {
	b := s.besaidRP
	b.mu.Lock()
	defer b.mu.Unlock()
	f, ok := b.flows[id]
	if !ok || b.now().After(f.exp) {
		return nil
	}
	return f
}

func (s *server) handleBesaidRPQR(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method", "Använd GET.")
		return
	}
	f := s.rpFlowFor(r.URL.Query().Get("id"))
	if f == nil {
		writeErr(w, http.StatusNotFound, "besaid_expired", "Inloggningen med BesaID har gått ut. Försök igen.")
		return
	}
	t := int64(s.besaidRP.now().Sub(f.started) / time.Second)
	writeJSON(w, http.StatusOK, obj{"qr": besaidQRData(f.start.QRStartToken, f.start.QRStartSecret, t)})
}

func (s *server) handleBesaidRPCancel(w http.ResponseWriter, r *http.Request) {
	b := s.besaidRP
	if !besaidPost(w, r) {
		return
	}
	id, ok := readID(w, r)
	if !ok {
		return
	}
	b.mu.Lock()
	f := b.flows[id]
	delete(b.flows, id)
	b.mu.Unlock()
	if f != nil {
		var out map[string]any
		_ = b.post("/rp/v1/cancel", obj{"orderRef": f.start.OrderRef}, &out)
	}
	writeJSON(w, http.StatusOK, obj{"status": besaidStatusFail})
}

func (s *server) handleBesaidRPStatus(w http.ResponseWriter, r *http.Request) {
	b := s.besaidRP
	if !besaidPost(w, r) {
		return
	}
	if !s.allowN("besaidstatus:"+s.hashIP(s.clientIP(r)), 1200, time.Hour) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "För många försök. Försök igen senare.")
		return
	}
	id, ok := readID(w, r)
	if !ok {
		return
	}
	b.mu.Lock()
	f, ok := b.flows[id]
	if ok && (b.now().After(f.exp) || f.busy) {
		if f.busy {
			b.mu.Unlock()
			writeJSON(w, http.StatusOK, obj{"status": besaidStatusWait, "message": besaidHints[besaidHintSign]})
			return
		}
		delete(b.flows, id)
		ok = false
	}
	if ok {
		f.busy = true
	}
	b.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusOK, obj{"status": besaidStatusFail, "message": "Inloggningen med BesaID har gått ut. Försök igen."})
		return
	}
	release := func() { b.mu.Lock(); f.busy = false; b.mu.Unlock() }
	drop := func() { b.mu.Lock(); delete(b.flows, id); b.mu.Unlock() }
	var c besaidCollect
	if err := b.post("/rp/v1/collect", obj{"orderRef": f.start.OrderRef}, &c); err != nil {
		release()
		log.Printf("besaid: collect: %v", err)
		writeJSON(w, http.StatusOK, obj{"status": besaidStatusWait, "message": "Kunde inte nå BesaID, försöker igen …"})
		return
	}
	switch c.Status {
	case besaidStatusWait:
		release()
		msg := besaidHints[c.HintCode]
		if msg == "" {
			msg = besaidHints["outstandingTransaction"]
		}
		writeJSON(w, http.StatusOK, obj{"status": besaidStatusWait, "message": msg})
		return
	case besaidStatusDone:
	default:
		drop()
		msg := besaidHints[c.HintCode]
		if msg == "" {
			msg = "Inloggningen med BesaID avbröts."
		}
		writeJSON(w, http.StatusOK, obj{"status": besaidStatusFail, "message": msg})
		return
	}
	drop() // ett resultat används en gång, oavsett utfall
	email, err := b.verify(c.CompletionData, f.start.OrderRef)
	if err != nil {
		log.Printf("besaid: underkänt resultat: %v", err)
		writeJSON(w, http.StatusOK, obj{"status": besaidStatusFail, "message": "Inloggningen med BesaID kunde inte kontrolleras."})
		return
	}
	if b.revoked(f.start.OrderRef) {
		writeJSON(w, http.StatusOK, obj{"status": besaidStatusFail, "message": "BesaID-certifikatet är spärrat eller kunde inte kontrolleras."})
		return
	}
	if !s.isAdminEmail(email) {
		s.record(s.roleEntry(r, roleAdmin, email, "", "login-besaid-denied"))
		writeJSON(w, http.StatusOK, obj{"status": besaidStatusFail, "message": "BesaID-kontot är inte upplagt som administratör."})
		return
	}
	s.record(s.roleEntry(r, roleAdmin, email, "", "login-besaid"))
	out := s.fullSession(roleAdmin, email)
	out["status"] = besaidStatusDone
	writeJSON(w, http.StatusOK, out)
}
