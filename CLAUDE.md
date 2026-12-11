# CBOM-analys – instruktioner för Claude Code

Läs också `HANDOFF.md` (nuläge, vad som är verifierat och nästa steg).

## Vad projektet är
Webbtjänst som skannar TLS-konfigurationen hos publika webbplatser, visar en bedömning med rekommendationer och källor, och exporterar resultatet som CBOM i CycloneDX 1.6. Fokus på post-kvantkryptografi (hybrid X25519MLKEM768). Ägare: Techstage AB, kontakt info@techstage.se.

- Repo: `valonh-dotcom/cbom-analys`, gren `main`. Render bygger om automatiskt vid push till `main`.
- Drift: Render (Docker, gratisplan, Frankfurt), https://cbom-analys.onrender.com och cbom.techstage.se.
- `docs/index.html` publiceras även via GitHub Pages; där finns ingen server, så bara inläsning av CBOM-filer fungerar.

## Struktur
- `server/besaid_oidc.go` (BesaID via OIDC, `/admin.html`) och `server/besaid_rp.go` (BesaID direkt mot RP-API:t med CBOM-certifikatet, `/admin2.html`).
- `server/main.go` – Go-servern (Go 1.27, bara standardbiblioteket): skanning, SSRF-skydd, hastighetsgränser, e-postverifiering via Brevo, admin, historik (minne, fil eller Upstash Redis), GDPR-sök och radering.
- `server/main_test.go` – tester.
- `server/web/` – `admin.html` (svenska/engelska via ordlistan `EN` och reglerna `RX`; inloggning med BesaID via OIDC), `admin2.html` (samma admin, men BesaID-inloggning direkt mot RP-API:t med QR-kod; ändringar i admin görs i båda), `konto.html` (kundinloggning), `qr.js` (QR-generator, delas av admin och kundsidan) och juridiska sidor i par: `villkor.html`/`terms.html`, `integritet.html`/`privacy.html`, `om-skannern.html`/`about-scanner.html`. `server/web/index.html` kopieras från `docs/index.html` vid bygget och checkas inte in.
- `docs/index.html` – hela webbsidan (HTML, CSS och JavaScript i en fil).
- `src/` – PowerShell-skanner och lokal körning för Windows. `tools/build.py` bygger allt-i-ett-filen.
- `Dockerfile` (i roten), `render.yaml`, `.github/workflows/check.yml` (Go, JavaScript-syntax, PowerShell-syntax).
- Dokumentation: `README.md`, `RENDER.md`, `LAUNCH.md`, `GDPR.md`, `SECURITY.md`, `CHANGELOG.md`.

## Kommandon
```bash
cd server
cp ../docs/index.html web/index.html
gofmt -l .            # ska inte lista något
go vet ./...
go test ./...
# Kör lokalt; engångskoder skrivs i loggen i stället för att mejlas:
VERIFY_SECRET=minst-16-tecken-lokalt MAIL_PROVIDER=log ADMIN_EMAILS=du@example.org go run .
# http://localhost:8080 och http://localhost:8080/admin.html
```
Koden kräver Go 1.27 (`crypto/mldsa` för inloggning med BesaID, `tls.ConnectionState.CurveID` och `//go:debug tlssha1`). Med äldre Go går den inte att bygga.

## Regler
- **Hemligheter** (BREVO_API_KEY, VERIFY_SECRET, UPSTASH-token, ADMIN_TOKEN, ADMIN_TOTP). Nycklar för autentiseringsappen sparas krypterade i Upstash (`cbom:mfa`) med nyckel härledd från VERIFY_SECRET hör hemma i Render, aldrig i repot eller i loggar.
- **Push till `main` driftsätter.** Fråga ägaren innan du pushar till `main`; arbeta annars i en gren och öppna en pull request.
- **Språk:** gränssnittet skrivs på svenska. Varje ny text behöver en engelsk översättning i ordlistan i `docs/index.html` (exakt sträng som nyckel). Texter med variabler översätts med listan med reguljära uttryck. Kontrollera att engelskt läge inte visar kvar svenska.
- **Admin på engelska:** varje ny text i `admin.html` behöver en post i `EN` (exakt sträng) eller en regel i `RX`. Kontrollera att engelskt läge inte visar kvar svenska.
- **Juridiska sidor** finns på svenska och engelska. Ändra alltid båda i samma commit.
- **Säkerhet i webbsidan:** allt innehåll från filer eller servern escapas med `esc()`, siffror tolkas med `Number()`. Inga externa skript, typsnitt eller resurser (CSP tillåter bara `self`). Ingen localStorage, bara sessionStorage.
- **Loggning:** standardloggen (stdout) får inte innehålla namn eller e-postadresser. Personuppgifter finns bara i historiken.
- **Referenser:** använd gällande RFC:er. TLS 1.3 är RFC 9846 (ersätter 8446). RFC 9325 är uppdaterad av RFC 9852 och RFC 10015. Kontrollera status hos rfc-editor.org innan du lägger till en ny referens.
- **Färger:** gitterviolett (`--accent`) är profilfärg och betyder också "kvantsäkert". Grön, gul och röd används bara för status.
- **Ändringslogg:** lägg till en rad i `CHANGELOG.md` för varje ändring användaren ser.
- Kör `gofmt`, `go vet` och `go test` innan du committar Go-ändringar.
