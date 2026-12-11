# Ändringslogg

## Kommande

- Ny sida `/admin2.html`: samma admin, men inloggningen med BesaID går direkt mot BesaID:s RP-API med CBOM-analys eget ML-DSA-65-certifikat och en QR-kod på sidan. CBOM-analys kontrollerar underskriften, kedjan och spärrstatusen själv, se `RENDER.md`, avsnitt 18.
- Servern kräver nu Go 1.27 (ML-DSA i standardbiblioteket).
- Administratörer kan logga in med BesaID (knappen **Logga in med BesaID** i admin). BesaID räcker ensam, utan e-postkod eller kod från autentiseringsappen. Kopplingen går via BesaID:s inloggningstjänst med OIDC (code flow med PKCE), se `RENDER.md`, avsnitt 17.

## 0.2.0

- Tydligare besked när samma kod från appen används två gånger, till exempel på dator och mobil samtidigt: *Koden har redan använts, vänta på nästa kod*. Det räknas inte längre som ett felförsök. En ny telefon kan aktiveras direkt efter att den gamla har använts.
- Admin fungerar i mobilen: flikarna scrollar i sidled, tabellernas rader visas som kort med rubrik per fält, och knappar och fält är lättare att träffa. Datorvyn är oförändrad.
- Reservkod via e-post vid ny eller tappad telefon: välj e-postkod vid inloggningen och registrera den nya telefonen direkt. Den gamla appen slutar fungera, personen får ett mejl, och vid byte för en administratör får även övriga administratörer ett mejl. Gäller admin och kunder och loggas i adminloggen.
- Tydligare inloggning: sidan frågar efter koden från autentiseringsappen, med en knapp för e-postkod första gången. Gäller admin och kunder.
- Skärpt OTP-säkerhet: larm via e-post när appen registreras eller nollställs och efter 5 fel, spärr i en timme efter 10 fel, byte av telefon kräver nuvarande kod, och mejl skickas i bakgrunden så att svarstiden inte avslöjar konton.
- Kundkonton för betalande kunder: läggs till, avaktiveras och raderas i admin (fliken Kunder), loggar in på `/konto.html` med samma metod som administratörer och får obegränsade skanningar. Allt loggas i adminloggen. Villkor och integritetspolicy har avsnitt om kundkonton.
- Den som har registrerat autentiseringsappen loggar in med bara koden från appen, utan e-postkod. Sidan svarar likadant oavsett om adressen har konto eller app.
- Admin finns på engelska (språkval uppe till höger).
- Tvåstegsverifiering med självregistrering: med `ADMIN_MFA=required` loggar varje administratör in med e-postkod första gången och skannar en QR-kod med Google eller Microsoft Authenticator. Därefter krävs koden från appen i ett tredje steg. Nycklarna sparas krypterade i Upstash. Ny flik för att se status, byta telefon och nollställa. `ADMIN_TOTP` är nu valfri, och en adress som saknas i `ADMIN_EMAILS` stoppar inte längre tjänsten.
- `tools/New-TotpSecret.ps1` tar flera adresser på en gång, skriver ut värdena för `ADMIN_EMAILS` och `ADMIN_TOTP` och kopierar `ADMIN_TOTP` till urklipp. Svenska tecken visas rätt i Windows PowerShell 5.1.
- Tvåstegsverifiering för admin med Google Authenticator eller Microsoft Authenticator (`ADMIN_TOTP`, TOTP enligt RFC 6238, skydd mot återanvända koder). Verktyget `tools/New-TotpSecret.ps1` skapar nyckeln lokalt. `ADMIN_TOKEN` stängs av när appen används.
- Repot: `.github`, `.gitignore` och `.dockerignore` tillagda (de saknades på GitHub, så kontrollerna i Actions kördes aldrig), dubbel `server/Dockerfile` borttagen, Go-koden formaterad med gofmt, samt `CLAUDE.md` och `HANDOFF.md` för arbete i Claude Code.
- Ny visuell profil: mörkt sidhuvud med ett punktgitter och basvektorer (ML-KEM bygger på gitter), gitterviolett som profilfärg och som markering för PQC som stöds, större rubrik med underrubrik, skanningskortet i blickfånget samt ikon. Villkor, integritet, Om skannern och admin använder samma färg.
- UX: PQC-rutan döljs när servern skannar (servern testar alltid PQC), kortare texter utan upprepning om port 443, tydliga textfält, inläsning av filer som hopfällbar del, sammanfattning med betyg, TLS, certifikat och PQC överst i resultatet, fynd sorterade efter allvar, begripliga PQC-värden, markering av samtyckesrutan vid fel, räknare och Jämför bara vid flera endpoints, och knappen Rensa resultat visas först när det finns resultat.
- Granskning (Opus 5.5): certifikatkedjan och värdnamnet valideras nu (nytt fynd "Certifikatet är inte betrott"), admin-gränsen räknar bara misslyckade försök, obegränsade adresser stoppas inte av väntetiden, fler reserverade nätblock blockeras, kontrollerad nedstängning vid omstart, fler säkerhetshuvuden och `Cache-Control: no-cache` för sidorna så att uppdateringar syns direkt.
- Nytt fynd: DHE-baserade cipher suites i TLS 1.2 (RFC 10015, juli 2026), och skärpt vägledning för suiter med RSA-nyckelutbyte och statiskt DH. Serverns Go-skanner kan inte upptäcka DHE, se `server/README.md`.
- Uppdaterade RFC-referenser: RFC 9846 (TLS 1.3), RFC 9852 och RFC 10015 (uppdaterar RFC 9325). Övriga (RFC 8996, 7465, 5280) kontrollerade mot RFC Editor och är gällande.
- `UNLIMITED_EMAILS` för adresser som inte begränsas. Andra portar än 443 kan skannas av administratörer.
- Ingen localStorage längre: språkvalet sparas i sessionslagring. Integritetspolicyn har avsnitt om cookies, tredje parter och ytterligare upplysningar, och sidan har en statisk sidfot med länkar till villkor och integritet samt information vid insamling.
- IP-adressen visas i klartext i admin-historiken (IPv6 som /64). Standardloggen har fortfarande bara hashad IP.
- Admin: knapptexten återgår efter sökning, historik och listor uppdateras när man byter flik, och Enter startar sökning i Dataskydd och Kopplingar.
- Villkor och integritetspolicy: utkastrutan borttagen, Techstage AB som tjänsteleverantör, testversion-förbehåll, hosting i Europa och inga platshållare kvar. Skriptet nämns inte längre i gränssnittet.
- Strict-Transport-Security och robots.txt. Se `LAUNCH.md` för checklista före publicering.
- **Rättat fel:** skanna-knappen gjorde ingenting efter den förra uppdateringen. Klickhanteraren hade tagits bort av misstag. Sidan testas nu i en riktig webbläsare.
- `EMAIL_POLICY=all` (eller `alla`) slår av kravet att e-postadressen ska höra till domänen.
- Tolerant inmatning av domäner i admin (en e-postadress eller URL tas om till domän).
- Fler referenser och svensk/europeisk vägledning: Ineras Anvisning kryptering (ARK_0036), BSI TR-02102, EU:s PQC-färdplan och NCSC (Sverige). Ny kontroll av cipher suites utan perfect forward secrecy.
- Dataskydd: standardloggen innehåller inga personuppgifter, och admin-sidan har en flik för att ta fram och radera uppgifter om en viss e-postadress, IP-adress eller domän. Se `GDPR.md`.
- Verifieringen på skannern följer adminsidans upplägg: namn och e-post först, därefter en dialogruta för koden (med knappar för att skicka igen och ändra adress).
- IPv4 prioriteras vid skanning, IPv6 används bara om inget annat finns, och den skannade adressen visas i resultatet.
- Godkända kopplingar: personer med e-post på en domän kan tillåtas skanna andra domäner som företaget äger.
- Spärrlista i admin med möjlighet att häva spärrar. Admin-sidan har fått enklare layout med flikar (Historik, Spärrade domäner, Adminlogg).
- Permanent lagring av historik och spärrar i Upstash Redis (valfritt).
- Administratörer kan skanna alla publika webbplatser utan e-postverifiering, med full loggning.
- Rättat fel där inloggning med token loggade ut direkt (tom spärrlista gav null).
- Engelska och svenska i webbsidan (språkväxlare), samt engelska versioner av villkor, integritetspolicy och Om skannern.
- Väntetiden för en webbplats kontrolleras innan e-poststeget, så användaren slipper verifiera i onödan.
- Fälten för e-post och kod rensas när man skannar en ny domän.
- Historik över skanningar (tid, domän, e-post, namn, IP), adminsida med sök och CSV, och möjlighet att spärra domäner direkt.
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
