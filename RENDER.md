# Köra på Render

Repot har en Blueprint (`render.yaml`) som skapar tjänsten åt dig.

## 1. Skapa tjänsten

1. Lägg repot på GitHub (se PUBLICERA.md).
2. I Render: **New → Blueprint**, välj repot och godkänn. Render bygger Dockerfilen och startar tjänsten.
3. När Render frågar efter `CONTACT`, skriv din e-postadress. `BLOCKLIST` kan lämnas tom.
4. Vänta tills tjänsten är *Live*. Adressen är `https://cbom-analys.onrender.com` (eller liknande).

`VERIFY_SECRET` skapas automatiskt av Render. **Ändra eller ta aldrig bort den efter lansering**, då slutar alla DNS-poster som användare har lagt in att gälla.

## 2. Kontrollera klient-IP (viktigt)

Hastighetsgränserna bygger på användarens IP. Render ligger bakom en proxy, så servern måste läsa rätt huvud. Blueprinten använder `CF-Connecting-IP`, eftersom Render enligt källor jag hittade ligger bakom Cloudflare, men det bör du verifiera:

1. Öppna `https://<din-tjänst>.onrender.com/api/whoami` i webbläsaren. Du ska se **din egen** publika IP-adress under `client_ip`.
2. Prova från en annan enhet eller mobilnät. Du ska få en annan adress.
3. Visar alla samma adress (Renders interna proxy) fungerar inte hastighetsgränserna. Ändra då `TRUST_PROXY_HEADER` i Render (till exempel `X-Forwarded-For`, där servern använder sista värdet), och testa om.
4. När det stämmer: sätt `ENABLE_WHOAMI` till `false` eller ta bort variabeln.

## 3. Testa tjänsten

- Skanna en domän du äger. Första gången ska du få en DNS-instruktion. Lägg in TXT-posten, vänta några minuter och skanna igen.
- Skanna en domän utan post, och kontrollera att du får instruktionen igen.
- Prova ett internt namn eller en IP-adress, och kontrollera att det nekas.
- Skanna samma domän två gånger i rad, och kontrollera att väntetiden gäller.

## 4. Plan, region och egen domän

- `plan: free` är bra för test men tjänsten vilar när ingen använder den, så första anropet kan ta en stund. Byt till en betald plan för riktig drift.
- Regionen är Frankfurt. Ändra i `render.yaml` om du vill ha en annan.
- Egen domän: Render Dashboard → tjänsten → Settings → Custom Domains.

## 5. Det här gäller specifikt Render

- **Delade utgående IP-adresser.** Renders utgående trafik går över IP-intervall som delas av alla tjänster i samma region, om du inte köper dedikerade utgående IP-adresser. Det betyder att systemägare som blockerar eller klagar på din skanner kan beröra andra Render-kunder, och att du inte kontrollerar omvänd DNS för adresserna. Ta fram dina intervall via tjänstens **Connect → Outbound** och skriv in dem på sidan Om skannern (`server/web/om-skannern.html`). Överväg dedikerade utgående IP-adresser före publik lansering.
- **Användarvillkor.** Jag har inte kunnat verifiera Renders regler om skanning. Läs Renders villkor och acceptable use policy och be gärna supporten om uttryckligt godkännande innan du går live.
- **Personuppgiftsbiträde.** Kontrollera att du kan teckna ett biträdesavtal med Render och uppdatera integritetspolicyn med leverantör och land.
- **Spärrlista.** Gratisplanen har ingen disk, så använd variabeln `BLOCKLIST` (kommaseparerade domäner) i stället för `BLOCKLIST_FILE`.
- **Loggar.** Renders loggar behåller du inte själv. Kontrollera retention i Renders inställningar så att den stämmer med integritetspolicyn.
