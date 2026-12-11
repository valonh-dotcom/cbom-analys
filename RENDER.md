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

**Slå på:** sätt `ADMIN_MFA=required` i Render, under **Environment**, och spara. Ta bort `ADMIN_TOTP` om du har lagt in den, den behövs inte.

**Första inloggningen** (varje administratör gör det själv, en gång):
1. Gå till `/admin.html`, ange e-postadressen och koden från e-posten.
2. Sidan visar en QR-kod. Öppna Google Authenticator eller Microsoft Authenticator, tryck på **+** och skanna koden. Går det inte att skanna finns nyckeln under **Ange nyckeln manuellt**.
3. Skriv in koden som appen visar och klicka på **Aktivera**.

**Därefter** anger man e-postadressen och sedan koden från appen. Sidan frågar efter koden från appen som standard. Första gången klickar man på **Första gången … Få en kod via e-post i stället**. Begär någon en e-postkod fast appen redan är registrerad skickas en reservkod, som bara leder till att registrera en ny telefon (se nedan). Sidan visar samma besked oavsett om adressen har konto eller app.

**Skydd runt koderna**
- **Varje kod gäller en gång:** en kod från appen kan bara användas en gång. Loggar du in på datorn och i mobilen samtidigt behöver du två koder: vänta tills appen visar nästa kod (högst 30 sekunder). Den andra webbläsaren får beskedet *Koden har redan använts*. Det räknas inte som ett felförsök.
- **Larm:** kontots ägare får ett mejl när en app registreras eller nollställs, och efter 5 felaktiga appkoder inom en timme.
- **Spärr:** efter 10 felaktiga appkoder inom en timme spärras inloggning med appen i en timme. Båda händelserna syns i adminloggen.
- **Byte av telefon** kräver koden från den app som används i dag, så att en kapad session inte räcker för att byta till en egen app.
- **Mejl i bakgrunden:** mejl skickas i bakgrunden, så att svarstiden inte avslöjar vilka adresser som finns.
- **Gränser i minnet:** spärrar, gränser och listan över använda koder ligger i minnet och nollställs vid omstart. Risken är liten, men känd.

**Upstash krävs i praktiken.** Registreringarna sparas krypterade i Upstash. Utan Upstash glöms de vid varje omstart, och då registrerar alla appen på nytt med bara e-postkod. Byt inte `VERIFY_SECRET`, eftersom nycklarna då inte kan dekrypteras och alla måste registrera om.

**Ny eller tappad telefon (reservkod via e-post):** välj **Få en kod via e-post i stället** vid inloggningen. Du får ett mejl med en reservkod, och med den registrerar du den nya telefonen. Den gamla appen slutar fungera när den nya aktiveras. Du får ett mejl om bytet, och vid byte för en administratör får även alla övriga administratörer ett mejl. Bytet syns i adminloggen som *Inloggning med reservkod* och *Ny telefon via reservkod*. Samma sak gäller kunder på `/konto.html` (kunden får mejlet, och bytet syns i adminloggen).

Har du kvar den gamla telefonen går det också att byta under fliken **Tvåstegsverifiering**, **Byt telefon** (kräver koden från den nuvarande appen). Nycklar som ligger i `ADMIN_TOTP` kan inte bytas med reservkod. Byt dem i Render.

**Vad reservkoden betyder för säkerheten:** den som tar sig in i en administratörs e-post kan registrera en egen telefon. Därför går mejl till alla administratörer vid varje sådant byte. Skydda e-postkontona med egen tvåstegsverifiering. Kommer du åt varken telefonen eller e-posten: en annan administratör nollställer dig under fliken **Tvåstegsverifiering**. Är du ensam administratör: sätt `ADMIN_MFA=off`, logga in, nollställ dig själv och sätt tillbaka `ADMIN_MFA=required`. Har en administratör eller kund lämnat, eller misstänker du intrång: nollställ appen och ta bort adressen.

**Säkert nu och framåt**
- Nycklarna är 160 bitar och skapas av servern med kryptografisk slump. De visas bara en gång, i din webbläsare, och lagras krypterade. Kvantdatorer halverar i värsta fall nyckelns styrka, så skyddet blir fortfarande cirka 80 bitar, och varje kod gäller 30 sekunder och kan bara användas en gång.
- Första registreringen bygger på e-posten. Låt därför varje administratör registrera sig direkt efter att `ADMIN_MFA` slagits på, och skydda e-postkontona med egen tvåstegsverifiering.
- Ta inte skärmbild av QR-koden och visa den inte för någon annan.
- Autentiseringsappar skyddar inte mot nätfiske. Passkeys (WebAuthn) gör det och är ett bra framtida steg.

**Fasta nycklar (valfritt):** vill du hellre skapa nycklarna själv kan du använda `ADMIN_TOTP` och `tools/New-TotpSecret.ps1`. Fasta nycklar går före registrerade och kan bara ändras i Render.

## 15. Kundkonton (obegränsade skanningar för betalande kunder)

1. Logga in i admin och öppna fliken **Kunder**. Fyll i kundens e-postadress, namn eller företag och en valfri anteckning (till exempel avtals- eller fakturanummer), och klicka på **Lägg till kund**.
2. Be kunden gå till `/konto.html` (länken **Logga in med kundkonto** finns på startsidan). Inloggningen fungerar som för administratörer: första gången med en kod från e-posten och registrering av autentiseringsappen med QR-kod (när `ADMIN_MFA=required`), därefter med bara koden från appen. Kundsessionen gäller i 8 timmar.
3. Inloggad kund skannar utan e-postverifiering, hastighetsgränser och väntetid. Villkoren, spärrlistan och domänregeln gäller fortfarande: med `EMAIL_POLICY=domain` får kunden bara skanna domäner som hör till e-postadressen eller som du har kopplat under **Godkända kopplingar**.
4. Under **Kunder** kan du avaktivera och aktivera ett konto (en avaktiverad kund kan varken logga in eller skanna, även med en pågående session), nollställa kundens app och radera kontot. Radering tar också bort kundens app.
5. Allt loggas i adminloggen: tillägg, aktivering, avaktivering, radering, nollställning samt kundernas inloggningar och registreringar (märkta **kund**). Kundernas skanningar finns i historiken med kundens namn och "(kund)".

Kundkontona sparas i Upstash (`cbom:customers`). Utan Upstash försvinner de vid omstart.

## 16. Språk i admin

Admin finns på svenska och engelska. Välj språk uppe till höger. Valet delas med startsidan under besöket.

## 17. Logga in som administratör med BesaID

Administratörer kan logga in med BesaID-appen i stället för e-postkod och autentiseringsapp. BesaID räcker ensam: nyckeln i telefonen och PIN-koden är två faktorer. E-postkod och app fungerar som förut, och adressen i BesaID måste finnas i `ADMIN_EMAILS`.

CBOM-analys är en vanlig OIDC-klient hos BesaID:s inloggningstjänst (`besaid-oidc`). Inget certifikat behövs i CBOM-analys. Själva inloggningen i appen skrivs under med ML-DSA-65 och kontrolleras av besaid-oidc. CBOM-analys kontrollerar sedan ID-token (RS256) mot besaid-oidc:s nycklar, och att den gäller just den här inloggningen och gjordes med BesaID-nyckeln.

1. Skapa klienten i besaid-oidc (administratören av BesaID gör det en gång):
   ```powershell
   $H = @{ Authorization = "Bearer $(Read-Host 'OIDC_ADMIN_TOKEN')" }
   $r = Invoke-RestMethod -Method Put -Uri "https://besaid-oidc.onrender.com/admin/v1/clients/cbom-analys" -Headers $H -ContentType "application/json" `
     -Body (@{ name = "CBOM-analys"; kind = "web"; alg = "RS256"
               redirectUris = @("https://cbom.techstage.se/admin/api/besaid/callback", "https://cbom-analys.onrender.com/admin/api/besaid/callback") } | ConvertTo-Json)
   $r.clientSecret | Set-Clipboard   # visas bara nu
   ```
2. Lägg in i Render, under **Environment**:

   | Variabel | Värde |
   |---|---|
   | `BESAID_OIDC_ISSUER` | `https://besaid-oidc.onrender.com` |
   | `BESAID_OIDC_CLIENT_ID` | `cbom-analys` |
   | `BESAID_OIDC_CLIENT_SECRET` | klienthemligheten från steg 1 (klistra in från urklipp) |
   | `BESAID_OIDC_REDIRECT_URIS` | `https://cbom.techstage.se/admin/api/besaid/callback,https://cbom-analys.onrender.com/admin/api/besaid/callback` |

3. Spara. Knappen **Logga in med BesaID** visas på `/admin.html`. Texten i appen är "Logga in på CBOM-analys".

Inloggningen loggas i adminloggen som `login-besaid` (eller `login-besaid-denied` om adressen inte är administratör). Sessionen gäller i 30 minuter, som vid övriga inloggningar. Klienthemligheten byts genom att köra steg 1 igen med `rotateSecret = $true`.

## 18. BesaID direkt mot RP-API:t (`/admin2.html`)

`/admin2.html` är samma admin, men inloggningen med BesaID går direkt mot BesaID:s RP-API i stället för via besaid-oidc. Sidan visar en QR-kod som du skannar med BesaID-appen, som visar *Logga in som administratör i CBOM-analys*. Båda sidorna kan vara på samtidigt, och en session gäller på båda.

CBOM-analys är då en egen e-tjänst i BesaID med ett ML-DSA-65-certifikat från BesaID:s RP-register (namnet i certifikatet, `CBOM`, visas i appen). CBOM-analys kontrollerar resultatet själv: underskriften (ML-DSA-65, och EC-delen för hybridtelefoner), kedjan till BesaID:s Användar-CA, att det är en legitimering för just den här ordern med CBOM-analys namn och text, samt spärrstatus hos BesaID (nekas om den inte går att kontrollera).

Lägg in i Render, under **Environment**:

| Variabel | Värde |
|---|---|
| `BESAID_SERVER_URL` | BesaID:s orderserver, samma adress som `EID_SERVER_URL` i BesaID:s tjänster |
| `BESAID_RP_CERT` | certifikatet från mejlet (eller `certs/cbom.crt` i RP-registret), hela PEM-blocket |
| `BESAID_RP_KEY` | innehållet i `cbom.key` (PKCS#8, seed-only). Hemlig: bara i Render, aldrig i repot, mejl eller chatt |
| `BESAID_USER_CA_CERT` | BesaID:s Användar-CA (PEM), samma som `EID_USER_CA_CERT` i BesaID:s tjänster |

Spara. Loggen visar e-tjänstens namn och när certifikatet går ut, och knappen **Logga in med BesaID** visas på `/admin2.html`. Förnya certifikatet i god tid (det förnyas automatiskt i RP-registret så länge samma CSR står kvar, och kommer då på mejl): byt `BESAID_RP_CERT` i Render. Inloggningen loggas som `login-besaid` precis som på `/admin.html`.

