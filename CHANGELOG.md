# Ändringslogg

## 0.2.0

- Verifiering via e-post: användaren anger namn och e-postadress och bekräftar med en engångskod (Brevo). Standardläget kräver en adress på webbplatsens domän. DNS- och filverifiering är borttagna.
- Ny publik server (`server/`, Go): skannar TLS utan OpenSSL, ägarverifiering via DNS, skydd mot SSRF, hastighetsgränser, spärrlista och minimal loggning.
- Skannern listar nu alla cipher suites som servern accepterar för TLS 1.2, och visar vilken nyckelutbytesgrupp som förhandlades.
- Utkast till användarvillkor, integritetspolicy och sidan Om skannern.
- Webbsidan känner av backend och visar samtycke och DNS-instruktioner.

## 0.1.0 (testversion)

- TLS-skanner för webbplatser (versioner, cipher suites, certifikat) som skapar CBOM i CycloneDX 1.6.
- Valfritt PQC-test av hybridgruppen X25519MLKEM768 via OpenSSL 3.5 eller senare.
- Webbapp för analys, jämförelse och export, med rekommendationer och referenser (NIST, IETF m.fl.).
- Allt-i-ett-start via CbomApp.cmd eller CbomApp.ps1.
