# Köra på Render

Repot har en Blueprint (`render.yaml`) som skapar tjänsten åt dig. Dockerfilen ligger i repots rot.

## 1. Skapa tjänsten

1. Lägg repot på GitHub (se PUBLICERA.md).
2. I Render: **New → Blueprint**, välj repot och godkänn.
3. Fyll i de värden Render frågar efter (`BREVO_API_KEY`, `MAIL_FROM`, `CONTACT`). Vill du testa utan e-postleverantör först, se avsnitt 3.

`VERIFY_SECRET` skapas automatiskt. Den signerar sessioner och hashar IP-adresser. Om den byts måste användare som just bekräftat sin e-post göra om det (inget annat går förlorat).

Skapade du tjänsten för hand i stället för via Blueprint måste du lägga in miljövariablerna själv under **Environment**, enligt `render.yaml`.

## 2. Klient-IP (viktigt)

Hastighetsgränserna bygger på användarens IP. Öppna `https://<din-tjänst>.onrender.com/api/whoami`. Du ska se **din egen** publika IP under `client_ip`, och en annan adress från en annan enhet. Visar alla samma adress, ändra `TRUST_PROXY_HEADER` (till exempel `X-Forwarded-For`). När det stämmer: sätt `ENABLE_WHOAMI` till `false`.

## 3. E-post: testa först, koppla sedan på riktig leverantör

Tjänsten skickar en engångskod till användaren. Renders gratisplan blockerar SMTP, så e-post skickas via en leverantörs HTTPS-API. Koden stöder Brevo.

**Test utan leverantör (bara för dig):** sätt `MAIL_PROVIDER=log`. Koden skrivs då i Renders logg i stället för att skickas. Använd aldrig det här läget publikt.

**Riktig drift med Brevo:**
1. Skapa ett konto på brevo.com.
2. Lägg till och verifiera en avsändare. För bra leverans: autentisera din egen domän (SPF/DKIM) och skicka från en adress där, till exempel `no-reply@din-domän.se`. Meddelanden som skickas "från" en gratisadress (Gmail m.fl.) hamnar ofta i skräppost.
3. Skapa en API-nyckel (SMTP & API → API-nycklar).
4. Sätt i Render: `BREVO_API_KEY` (nyckeln), `MAIL_FROM` (den verifierade avsändaren) och ta bort `MAIL_PROVIDER`.
5. Kontrollera Brevos aktuella gränser för gratisplanen. Tjänsten har ett eget dagstak (`MAIL_DAILY_CAP`, standard 200).

## 4. Testa tjänsten

- Skanna en domän du har en e-postadress på. Du ska bli ombedd att ange namn och e-post, få en kod och sedan få ett resultat.
- Prova en e-postadress på en annan domän och kontrollera att den nekas (standardläget `EMAIL_POLICY=domain`).
- Skanna samma domän två gånger i rad och kontrollera att väntetiden gäller.
- Prova ett internt namn eller en IP-adress och kontrollera att det nekas.

## 5. Plan, region och egen domän

- `plan: free` vilar när ingen använder tjänsten, så första anropet kan ta en stund. Byt till en betald plan för riktig drift.
- Regionen är Frankfurt. Ändra i `render.yaml` om du vill ha en annan.
- Egen domän: Render Dashboard → tjänsten → Settings → Custom Domains.

## 6. Det här gäller specifikt Render

- **Delade utgående IP-adresser.** Renders utgående trafik går över IP-intervall som delas av alla tjänster i regionen, om du inte köper dedikerade utgående IP-adresser. Systemägare som blockerar eller klagar på din skanner kan därför beröra andra kunder, och du kontrollerar inte omvänd DNS. Hitta intervallen under tjänstens **Connect → Outbound** och skriv in dem på sidan Om skannern (`server/web/om-skannern.html`).
- **Användarvillkor.** Jag har inte kunnat verifiera Renders regler om skanning. Läs Renders villkor och be supporten om godkännande innan du går live.
- **Personuppgiftsbiträden.** Du behöver biträdesavtal med Render och med din e-postleverantör, och ska nämna dem i integritetspolicyn. Loggarna innehåller nu namn och e-post (se `LOG_IDENTITY`), så kontrollera Renders loggretention mot den lagringstid du anger.
- **Spärrlista.** Gratisplanen har ingen disk, så använd `BLOCKLIST` (kommaseparerade domäner).

## 7. Historik, spärrar och admin

- **Lägga till en administratör:** i Render, under **Environment**, sätt `ADMIN_EMAILS` till adresserna, kommaseparerade, till exempel `du@foretag.se,kollega@foretag.se`. Spara. Efter omdeploy öppnar de `https://<din-tjänst>.onrender.com/admin.html`, anger sin adress och får en engångskod. **Ta bort en administratör** genom att ta bort adressen ur listan. E-postutskicket måste vara konfigurerat (Brevo, eller `MAIL_PROVIDER=log` för test där koden syns i Renders logg).
- **Se vem som skannat vad:** på admin-sidan söker du på domän, e-post, namn eller IP, filtrerar på händelse och laddar ner CSV. Adminåtgärder loggas också (händelsen `admin`). Utan `ADMIN_EMAILS` och `ADMIN_TOKEN` är admin avstängd.
- **Reservlösenord:** `ADMIN_TOKEN` (minst 20 tecken) fungerar fortfarande om du sätter den, men är valfri.
- **IP-adress i historiken:** standard är IP i klartext (`LOG_IP=plain`), så du ser till exempel `203.0.113.7` (IPv6 som /64). Vill du i stället pseudonymisera, sätt `LOG_IP=hash` och uppdatera integritetspolicyn.
- **Spärra en domän:** antingen på admin-sidan (direkt) eller genom att lägga domänen i `BLOCKLIST` i Render (till exempel `exempel.se,annan.com`), vilket sparas bestående men kräver omdeploy. Gör gärna båda.
- **Historiken och omstarter:** på gratisplanen finns ingen disk, så historiken och admin-spärrar finns bara i minnet och försvinner vid omstart eller när tjänsten vilar. För bestående historik behövs en betald plan med en disk (se kommentaren i `render.yaml`), och `HISTORY_FILE=/data/history.jsonl`. Alternativt kan du skicka Renders loggar till en extern loggtjänst.
- **Rensning:** poster äldre än `RETENTION_DAYS` (standard 30) tas bort automatiskt.

## 8. Spara historik och spärrlista permanent (Upstash)

Utan lagring finns historiken och admin-spärrar bara i minnet och försvinner vid omstart. Gratisplanen på Render har ingen disk, så använd en liten extern Redis-databas:

1. Skapa ett gratiskonto på upstash.com och en **Redis-databas**. Välj en EU-region (till exempel Frankfurt eller Irland). Gratisnivån räcker gott (500 000 kommandon per månad, 256 MB enligt de uppgifter jag hittade, kontrollera aktuella gränser).
2. Öppna databasen och kopiera **REST-URL:en** och **REST-token** (inte Redis-adressen med port 6379).
3. Lägg in i Render: `UPSTASH_REDIS_REST_URL` (börjar med `https://`) och `UPSTASH_REDIS_REST_TOKEN`. Spara.
4. Efter omdeploy sparas historiken och admin-spärrarna i databasen. Du ser det i loggen ("sparas i Upstash") och på admin-sidan ("Sparas permanent i Upstash").

Tänk på att Upstash blir ett personuppgiftsbiträde (namn och e-post i historiken). Teckna biträdesavtal, välj EU-region och lägg till leverantören i integritetspolicyn. Posterna rensas efter `RETENTION_DAYS`.

**Varför inte spara spärrar direkt i Renders miljövariabler från admin-sidan?** Det går tekniskt via Renders API, men kräver en API-nyckel som ger tillgång till hela ditt Render-konto och alla hemligheter, och varje ändring startar om tjänsten. Det är ett onödigt stort risktagande. `BLOCKLIST` i Render fungerar fortfarande för spärrar du vill hantera där.

## 9. Administratörer skannar utan begränsningar

Inloggade administratörer kan skanna alla publika webbplatser utan e-postverifiering, domänkrav eller väntetid. På admin-sidan: **Öppna skannern** (du är då inloggad som admin). Alla skanningar loggas med din e-post, namnet "admin", IP och tid. Spärrlistan och skyddet mot interna adresser gäller även för admin.

## 10. Företag med flera domäner utan e-post

Standardläget kräver att e-postadressen tillhör webbplatsens domän. Äger ett företag fler tjänster utan egna mejladresser kan du koppla ihop dem: på admin-sidan, fliken **Godkända kopplingar**, anger du företagets e-postdomän (till exempel `foretag.se`) och de domäner den får skanna (`tjanst1.com, tjanst2.io`). Kopplingen sparas i Upstash. Du kan också sätta variabeln `OWNER_MAP` i Render (`foretag.se=tjanst1.com,tjanst2.io;annat.se=x.org`).

Kontrollera att företaget verkligen äger tjänsterna, och att leverantören av tjänsten inte har invändningar mot skanning av sin infrastruktur.

## 11. Slå av kopplingen mellan e-postadress och domän

Vill du att vem som helst som bekräftat en e-postadress och godkänt villkoren får skanna vilken publik webbplats som helst (som SSL Labs gör, men med identifiering), sätt i Render, under **Environment**:

```
EMAIL_POLICY=all
```

Spara, så startar tjänsten om. Skanningarna loggas fortfarande med namn, e-post, IP och tid, och spärrlistan gäller. Vill du även slå av e-postverifieringen helt, sätt `MODE=open`, men då kan du inte längre se vem som skannat, vilket jag inte rekommenderar. Ha kvar ett bra användarvillkor och en fungerande spärrrutin.

## 12. Dataskydd och radering

Admin-sidan har fliken **Dataskydd** där du hittar och raderar uppgifter om en viss e-postadress, IP-adress eller domän, och laddar ner träffarna som CSV (utdrag). Standardloggen i Render innehåller inga namn eller e-postadresser. Läs `GDPR.md` för vad som lagras var, och vad du själv behöver ordna (biträdesavtal med Render, Brevo och Upstash, och kontrollera Brevos och Renders lagringstider).

## 13. ENABLE_WHOAMI, obegränsade adresser och portar

- **`ENABLE_WHOAMI`:** ska vara `false` (eller tas bort) i drift. Med `true` finns sidan `/api/whoami` som visar den klient-IP servern ser. Den behövs bara första gången för att kontrollera att `TRUST_PROXY_HEADER` är rätt. Ändra värdet till `false` i Render och spara.
- **`UNLIMITED_EMAILS`:** kommaseparerade e-postadresser som inte begränsas av hastighetsgränser, e-posttaket `MAIL_DAILY_CAP` eller väntetid vid skanning (till exempel kollegor och testkonton). Administratörer i `ADMIN_EMAILS` är alltid undantagna. Verifieringen med kod och domänkravet (`EMAIL_POLICY`) gäller fortfarande för dem.
- **Portar:** alla användare skannar port 443. Administratörer kan skanna andra portar genom att skriva `example.org:8443` i sökfältet när de är inloggade (via **Öppna skannern** på admin-sidan).

## 14. Tvåstegsverifiering för admin (Google eller Microsoft Authenticator)

När `ADMIN_TOTP` är satt loggar administratörer in med **både** koden från e-posten och en kod från appen. Det betyder att någon som kommer åt din e-post ändå inte kan logga in.

1. **Skapa nycklarna på din egen dator**, en per administratör. De skickas ingenstans:
   ```powershell
   cd $HOME\Downloads
   Invoke-WebRequest https://raw.githubusercontent.com/valonh-dotcom/cbom-analys/main/tools/New-TotpSecret.ps1 -OutFile New-TotpSecret.ps1
   powershell -ExecutionPolicy Bypass -File .\New-TotpSecret.ps1 -Email "anna@foretag.se,bo@foretag.se"
   ```
   Skriptet visar varje persons nyckel (32 tecken) och värdena för `ADMIN_EMAILS` och `ADMIN_TOTP`, och kopierar värdet för `ADMIN_TOTP` till urklipp. Ge varje administratör bara sin egen nyckel, personligen eller via en lösenordshanterare.
2. **Lägg in nyckeln i appen:** Google Authenticator: **+ → Ange en installationsnyckel**. Microsoft Authenticator: **+ → Annat konto → Ange kod manuellt**. Välj tidsbaserad.
3. **Lägg in i Render**, under **Environment**, och spara:
   ```
   ADMIN_TOTP=admin@techstage.se:NYCKELN,kollega@techstage.se:ANNAN_NYCKEL
   ```
   Varje adress måste finnas i `ADMIN_EMAILS`. Administratörer utan nyckel kan inte logga in.
4. **Prova** att logga in i ett privat webbläsarfönster innan du stänger det fönster där du redan är inloggad.

**Säkert nu och framåt**
- **Längd:** 160 bitar (20 byte, 32 tecken i base32), som RFC 4226 rekommenderar. Kortare nycklar avvisas när tjänsten startar.
- **Kvantdatorer:** koderna bygger på HMAC-SHA1 med en hemlig nyckel. Kvantdatorer halverar i bästa fall nyckelns styrka (Grovers algoritm), så 160 bitar ger fortfarande cirka 80 bitars skydd mot ett sådant angrepp. Varje kod gäller dessutom bara i 30 sekunder och kan inte användas två gånger.
- **Förvaring:** spara nyckeln i en lösenordshanterare som reserv, och nyckeln finns bara där, i appen och i Render. Klistra aldrig in den i chattar, e-post, ärenden eller QR-kodsidor på nätet. Ta inte skärmbild av den.
- **Byt nyckel** om den kan ha läckt, om en telefon försvinner eller när en administratör slutar: skapa en ny, uppdatera Render och ta bort det gamla kontot i appen.
- **Ny telefon:** flytta kontot med appens egen överföring, eller lägg in nyckeln från lösenordshanteraren igen.
- **Utelåst:** ta bort `ADMIN_TOTP` i Render tillfälligt, logga in med e-postkod och lägg sedan in en ny nyckel.
- **Nästa nivå:** autentiseringsappar skyddar inte mot nätfiske, där någon lurar dig att skriva koden på en falsk sida. Passkeys (WebAuthn) gör det och är ett bra framtida steg.
