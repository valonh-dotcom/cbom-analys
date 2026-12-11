# Nuläge (9 december 2026)

## Verifierat
- Go-servern kompilerar, `go vet` är rent och alla tester går igenom (kontrollerat med Go 1.24 och en tillfällig ersättning för `CurveID`, som kräver 1.25). Riktig kontroll med Go 1.25 sker i GitHub Actions och i Render.
- Lokal körning med `MAIL_PROVIDER=log`: hälsokontroll, säkerhetshuvuden, e-postverifiering (fel domän, fel kod, rätt kod), portspärr för icke-admin, SSRF-skydd, ursprungskontroll och adminskydd fungerar. Standardloggen innehåller inga namn eller e-postadresser.
- Webbsidan och adminsidan är provkörda i Chromium (flöde, engelska, portar, XSS med skadlig CBOM-fil, certifikatfynd).

## Inte verifierat
- `/admin2.html` (BesaID direkt mot RP-API:t med CBOM-certifikatet): testad mot en falsk orderserver i GitHub Actions (Go 1.27), inte mot riktiga BesaID. Se `RENDER.md`, avsnitt 18. Claude-miljön har bara Go 1.24, så Go-testerna för ML-DSA körs bara i Actions. Go 1.27 tog bort GODEBUG `tls3des` och `tlsrsakex`; skannern sätter de gamla sviterna uttryckligen och borde fortfarande hitta 3DES och RSA-nyckelutbyte, men kontrollera med en riktig skanning mot en sådan server.
- Inloggning med BesaID för administratörer (gren `admin1`, OIDC via besaid-oidc): testad mot en falsk OIDC-provider (lyckat flöde och 23 avvisningsfall), inte mot riktiga besaid-oidc. Se `RENDER.md`, avsnitt 17.
- En riktig skanning mot en publik webbplats (görs på Render efter driftsättning).
- Att `TRUST_PROXY_HEADER=CF-Connecting-IP` inte kan förfalskas på Render. Kontrollera med `ENABLE_WHOAMI=true` och stäng sedan av.

## Att göra för ägaren (Render och juridik)
- Render: `ENABLE_WHOAMI=false`, `VERIFY_SECRET` satt och oförändrad, `ADMIN_EMAILS`, Brevo-nyckel och avsändare, Upstash i EU-region, `ADMIN_MFA=required` (tvåstegsverifiering för admin, kräver Upstash), valfritt `UNLIMITED_EMAILS` och `EMAIL_POLICY=all`.
- Se `LAUNCH.md` (checklista) och `GDPR.md` (biträdesavtal, lagringstider, jurist).

## Kundkonton
- Fliken Kunder i admin, inloggning på `/konto.html`, 8 timmars session, obegränsade skanningar. Sparas i Upstash (`cbom:customers`).

## Kända begränsningar
- Go:s TLS-bibliotek kan inte erbjuda DHE-suiter eller statiskt DH/ECDH, så serverns skanning upptäcker inte DHE (RFC 10015). Fyndet visas bara för CBOM-filer från andra skannrar.
- Hastighetsgränser och väntande koder ligger i minnet och nollställs vid omstart (godtagbart för en instans).
- CSP tillåter inline-skript eftersom sidorna är enfilssidor.

## Idéer för nästa steg
- Kontrollera DHE med en separat sond (till exempel OpenSSL i containern).
- Flytta inline-skript till egna filer så att CSP kan skärpas.
- Ett eget typsnitt som fil i projektet för profilen.
