# cbom-server (publik skanningstjänst)

En enda Go-binär (eller Docker-image) som serverar webbsidan och skannar TLS-konfigurationen för publika webbplatser. Kräver ingen OpenSSL. Skyddsåtgärderna är byggda för publik drift, men **juridisk granskning krävs innan du går live** (se checklistan längst ned).

## Köra

```
cp ../docs/index.html web/index.html      # eller: python ../tools/build.py
VERIFY_SECRET="byt-till-en-lång-slumpmässig-sträng" go run .
```

Kräver Go 1.27 eller senare (ML-DSA för inloggning med BesaID). Med Docker (från repots rot):

```
docker build -t cbom-server .
docker run -p 8080:8080 -e VERIFY_SECRET=... -e MODE=verified cbom-server
```

Lägg tjänsten bakom en omvänd proxy som sköter HTTPS (till exempel Caddy, nginx eller plattformens egen). Sätt då `TRUST_PROXY_HEADER` så att hastighetsgränserna ser riktig klient-IP.

Köra på Render: se [../RENDER.md](../RENDER.md).

## Inställningar (miljövariabler)

| Variabel | Standard | Betydelse |
|---|---|---|
| `VERIFY_SECRET` | (krävs, minst 16 tecken) | Hemlighet som signerar sessioner och hashar IP-adresser. |
| `MODE` | `email` | `email`: användaren bekräftar namn och e-post med en engångskod. `open`: ingen verifiering (**först efter juridisk granskning**). Äldre värdet `verified` tolkas som `email`. |
| `ADDR` | `:PORT` eller `:8080` | Lyssningsadress. Om `ADDR` saknas används miljövariabeln `PORT` (Render m.fl.). |
| `TRUST_PROXY_HEADER` | tom | Huvud med klient-IP, till exempel `X-Real-IP`, `Fly-Client-IP` eller `X-Forwarded-For` (sista värdet används). |
| `RATE_PER_IP_HOUR` | `10` | Skanningar per IP och timme (IPv6 räknas per /64). |
| `HOST_COOLDOWN_MIN` | `10` | Minuter innan samma webbplats kan skannas igen. |
| `MAX_CONCURRENT` | `4` | Samtidiga skanningar. |
| `DAILY_CAP` | `2000` | Skanningar per dygn totalt. |
| `BLOCKLIST` | tom | Spärrade domäner, kommaseparerade (fungerar utan disk). |
| `ENABLE_WHOAMI` | tom | `true` visar `/api/whoami` med den klient-IP servern ser. Använd bara vid driftsättning. |
| `BLOCKLIST_FILE` | tom | Fil med spärrade domäner (en per rad, gäller även underdomäner). Se `blocklist.example.txt`. |
| `LOG_HOSTS` | `false` | `true` skriver domännamn i standardloggen (stdout). Domänen finns alltid i historiken. Standardloggen innehåller aldrig namn eller e-postadresser. |
| `CONTACT` | tom | E-post som visas i `/.well-known/security.txt`. |
| `EMAIL_POLICY` | `domain` | `domain`: e-postadressen måste tillhöra webbplatsens domän, eller vara kopplad till den (se `OWNER_MAP`). `all` (även `alla`/`any`): ingen koppling mellan e-postadress och domän krävs, och vem som helst som bekräftat en e-postadress och godkänt villkoren får skanna vilken publik webbplats som helst. Skanningarna loggas ändå. |
| `OWNER_MAP` | tom | Kopplar e-postdomäner till domäner de får skanna trots att adressen inte är på domänen. Format: `foretag.se=tjanst1.com,tjanst2.io;annat.se=x.org`. Kan även hanteras på admin-sidan (fliken Godkända kopplingar). |
| `BREVO_API_KEY`, `MAIL_FROM` | (krävs i läge `email`) | API-nyckel och verifierad avsändaradress hos Brevo. `MAIL_FROM_NAME` anger avsändarnamn. |
| `MAIL_PROVIDER` | tom | `log` skriver koden i loggen i stället för att skicka e-post. **Endast för test.** |
| `MAIL_DAILY_CAP` | `200` | Högst så många e-postkoder per dygn, så att e-postleverantörens kvot inte tar slut. Koder till administratörer och `UNLIMITED_EMAILS` räknas inte. |
| `UNLIMITED_EMAILS` | tom | E-postadresser (kommaseparerade) som inte begränsas av hastighetsgränser, e-posttaket (`MAIL_DAILY_CAP`) eller väntetid vid skanning. Administratörer (`ADMIN_EMAILS`) är alltid undantagna. |\n| `LOG_IDENTITY` | `true` | Loggar namn och e-post för den som begärt en skanning (spårbarhet). |
| `LOG_IP` | `plain` | `plain`: IP-adressen sparas i klartext i historiken (IPv6 som /64), så att du kan se och spåra den. `hash`: pseudonymiserad. Standardloggen (stdout) har alltid hashad IP. Integritetspolicyn anger klartext, så uppdatera den om du väljer `hash`. |
| `RETENTION_DAYS` | `30` | Hur länge historiken sparas. Äldre poster rensas automatiskt. |
| `HISTORY_FILE` | tom | Fil där historiken sparas (JSON-rader). Utan fil finns historiken bara i minnet och försvinner vid omstart. Kräver en disk på Render. |
| `UPSTASH_REDIS_REST_URL`, `UPSTASH_REDIS_REST_TOKEN` | tom | Permanent lagring av historik och spärrlista i Upstash Redis (REST). Överlever omstarter och omdeployer, kräver ingen disk. Båda måste sättas. |
| `ADMIN_EMAILS` | tom | Administratörer, kommaseparerade e-postadresser. De loggar in på `/admin.html` med en engångskod som skickas till adressen. Kräver e-postinställningarna. |
| `ADMIN_MFA` | `off` | `required` slår på tvåstegsverifiering för administratörer och kundkonton. Första inloggningen sker med e-postkod och registrering av Google Authenticator eller Microsoft Authenticator med QR-kod. Därefter loggar man in med bara koden från appen, utan mejl. Nycklarna sparas krypterade (AES-256-GCM, nyckel härledd från `VERIFY_SECRET`) i Upstash. Utan Upstash glöms de vid omstart. `ADMIN_TOKEN` stängs av. |
| `ADMIN_TOTP` | tom | Valfritt: fasta nycklar i stället för registrering, `namn@foretag.se:NYCKEL` per administratör (32 tecken base32). Slår också på tvåstegsverifiering. Skapa med `tools/New-TotpSecret.ps1`. |
| `ADMIN_TOKEN` | tom | Valfritt reservlösenord (minst 20 tecken) till admin. Lämna tomt om du bara vill använda e-postinloggning. Ignoreras när `ADMIN_TOTP` är satt. |

## Så fungerar verifieringen

1. Användaren anger namn och e-postadress. Servern skickar en sexsiffrig engångskod via Brevos HTTPS-API.
2. Användaren anger koden (gäller 15 minuter, högst fem försök) och får en signerad sessionstoken som gäller 30 minuter för just det värdnamnet.
3. Token skickas med skanningen. Inget lagras i en databas. Koden och väntande verifieringar finns bara i serverns minne.

**Domäner utan egna e-postadresser:** om ett företag äger flera webbplatser eller SaaS-tjänster utan e-post på domänen kan en administratör koppla företagets e-postdomän till de domänerna (admin-sidan, fliken Godkända kopplingar, eller `OWNER_MAP`). Personer med en adress på `foretag.se` får då skanna `tjanst1.com` och `tjanst2.io`.

**IP-adresser vid skanning:** skannern använder en IPv4-adress om webbplatsen har någon, och IPv6 bara om det är det enda som finns. Om en adress inte går att ansluta till provas nästa. Den adress som användes visas i resultatet.

**Viktigt om vad det bevisar:** e-postverifieringen visar att användaren kontrollerar adressen och gör användaren spårbar. Med `EMAIL_POLICY=domain` måste adressen dessutom tillhöra webbplatsens domän, vilket är ett rimligt ägarbevis. Med `any` bevisas inte att användaren äger webbplatsen, så den inställningen bör bara användas efter juridisk bedömning.

Skydd mot missbruk av e-postutskicket: namnfältet tillåter bara bokstäver och används inte i mejlet, och det finns gränser per IP (5 per timme), per adress (3 per timme) och per dygn.

## Historik och spärrning

- **Admin-inloggning:** lägg administratörernas adresser i `ADMIN_EMAILS`. Inloggningen sker med e-postkod (10 minuter) och ger en session på 30 minuter. Adressen kontrolleras vid varje anrop, så en borttagen administratör förlorar åtkomsten direkt efter omdeploy. Alla adminåtgärder (inloggning, sökning, CSV, spärr) loggas som händelsen `admin`.
- **Historik:** varje bekräftad skanning och varje skickad kod sparas med tid, värdnamn, e-post, namn och IP (enligt `LOG_IDENTITY` och `LOG_IP`). Öppna `/admin.html`, ange `ADMIN_TOKEN`, sök på domän, e-post, namn eller IP, och ladda ner CSV.
- **Spärra en domän:** på `/admin.html` (gäller direkt) och/eller i variabeln `BLOCKLIST` i Render (kommaseparerad, bestående). Spärren gäller även underdomäner och stoppar både koder och skanningar.
- **Spärrlistan i admin:** visar alla spärrar och varifrån de kommer (Render-variabeln `BLOCKLIST`, fil eller admin). Spärrar som lagts till i admin kan hävas med knappen "Häv spärr". Spärrar från `BLOCKLIST` ändras i Render.
- **Administratörer skannar utan begränsningar:** den som är inloggad som admin slipper e-postverifiering, domänkrav och väntetid, och kan skanna alla publika webbplatser. Skanningen loggas ändå (e-post, namn "admin", IP, tid). Spärrlistan och skyddet mot interna adresser gäller även admin.
- **Varaktighet:** historik och spärrar som läggs till på admin-sidan finns bara kvar efter en omstart om `HISTORY_FILE` respektive `BLOCKLIST_FILE` pekar på en disk.

## Kundkonton

Betalande kunder kan få konton med obegränsade skanningar. De läggs till, avaktiveras och raderas i admin (fliken **Kunder**) och loggar in på `/konto.html` med samma metod som administratörer. Kontona sparas i Upstash (`cbom:customers`). Se `RENDER.md` avsnitt 15.

## Dataskydd och radering (GDPR)

- **Standardloggen** (stdout, hos hostingleverantören) innehåller inga namn eller e-postadresser: bara hashad IP, ett hashat id och resultatkoder.
- **Historiken** (Upstash, fil eller minne) är den enda platsen med namn, e-post och IP. Den rensas automatiskt efter `RETENTION_DAYS` (standard 30).
- **Radera eller ta fram uppgifter:** admin-sidan, fliken **Dataskydd**. Sök på e-post, IP-adress (klartext eller hash) och/eller domän, ladda ner träffarna som CSV (utdrag) eller radera dem permanent. Raderingen gäller även väntande koder i minnet. Adminloggen raderas inte (ansvarsloggning) och raderingen loggas utan personuppgifter.
- Se `GDPR.md` för förteckning över vilka uppgifter som lagras, rutin för begäranden och punkter som en jurist bör bekräfta.

## Begränsningar i serverns skanning

Certifikatkedjan valideras mot rotcertifikaten i serverns container (Debian/distroless) och mot värdnamnet. Resultatet sparas som `cbom-scan:cert-trusted` och, vid fel, `cbom-scan:cert-error` (`hostname-mismatch`, `untrusted-issuer`, `insecure-algorithm`, `expired`).

Go:s TLS-bibliotek kan inte erbjuda DHE-baserade cipher suites (finita fält) eller statiskt DH och ECDH. Serverns egen skanning kan därför upptäcka RSA-nyckelutbyte (`TLS_RSA_…`) men inte DHE. Fyndet om DHE i TLS 1.2 (RFC 10015) visas bara för CBOM-filer från en annan skanner som listar sådana suiter.

## Skydd som finns inbyggda

- Bara publika värdnamn (inga IP-adresser, inga interna toppdomäner) och bara port 443.
- Alla adresser som värdnamnet pekar på måste vara publika. Skanningen ansluter sedan till den kontrollerade adressen (skydd mot DNS-rebinding och SSRF).
- Hastighetsgränser per IP, per webbplats och per dygn, samt tak för samtidiga skanningar.
- Spärrlista, loggning med hashad IP (och namn och e-post för spårbarhet, kan stängas av) och inga sparade resultat.
- Pauser mellan handskakningarna, och inga HTTP-anrop eller sårbarhetstester.

## Checklista före publik lansering

- [ ] Jurist har granskat `web/villkor.html`, `web/integritet.html` och `web/om-skannern.html`, och alla `[platshållare]` är ifyllda.
- [ ] Hostingleverantörens användarvillkor tillåter den här typen av trafik (be om godkännande vid behov).
- [ ] Fast utgående IP-adress med omvänt DNS-namn som pekar på tjänsten, och adresserna står på sidan Om skannern.
- [ ] Brevlåda för spärr- och missbruksärenden som bevakas, och en rutin för att lägga till domäner i spärrlistan.
- [ ] Biträdesavtal med hostingleverantören, och lagringstid för loggar satt (och verkligen tillämpad).
- [ ] `MODE=email` och `EMAIL_POLICY=domain` vid lansering. Öppet läge och `any` först efter juridisk bedömning.
- [ ] E-postleverantör vald, avsändardomän autentiserad (SPF/DKIM) och biträdesavtal tecknat.
- [ ] Testkört mot egna domäner: verifiering, spärr, hastighetsgräns och att interna adresser nekas.

## Tester

```
go vet ./... && go test ./...
```
