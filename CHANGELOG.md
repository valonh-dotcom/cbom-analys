# Ändringslogg

## 0.2.0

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
