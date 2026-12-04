# cbom-server (publik skanningstjänst)

En enda Go-binär (eller Docker-image) som serverar webbsidan och skannar TLS-konfigurationen för publika webbplatser. Kräver ingen OpenSSL. Skyddsåtgärderna är byggda för publik drift, men **juridisk granskning krävs innan du går live** (se checklistan längst ned).

## Köra

```
cp ../docs/index.html web/index.html      # eller: python ../tools/build.py
VERIFY_SECRET="byt-till-en-lång-slumpmässig-sträng" go run .
```

Kräver Go 1.25 eller senare. Med Docker (från repots rot):

```
docker build -f server/Dockerfile -t cbom-server .
docker run -p 8080:8080 -e VERIFY_SECRET=... -e MODE=verified cbom-server
```

Lägg tjänsten bakom en omvänd proxy som sköter HTTPS (till exempel Caddy, nginx eller plattformens egen). Sätt då `TRUST_PROXY_HEADER` så att hastighetsgränserna ser riktig klient-IP.

Köra på Render: se [../RENDER.md](../RENDER.md).

## Inställningar (miljövariabler)

| Variabel | Standard | Betydelse |
|---|---|---|
| `VERIFY_SECRET` | (krävs, minst 16 tecken) | Hemlighet för DNS-token och IP-hash. Byt den inte efter lansering, då slutar användarnas DNS-poster gälla. |
| `MODE` | `verified` | `verified`: ägaren måste lägga in en DNS-post. `open`: ingen DNS-verifiering. **Använd `open` först efter juridisk granskning.** |
| `ADDR` | `:PORT` eller `:8080` | Lyssningsadress. Om `ADDR` saknas används miljövariabeln `PORT` (Render m.fl.). |
| `TRUST_PROXY_HEADER` | tom | Huvud med klient-IP, till exempel `X-Real-IP`, `Fly-Client-IP` eller `X-Forwarded-For` (sista värdet används). |
| `RATE_PER_IP_HOUR` | `10` | Skanningar per IP och timme (IPv6 räknas per /64). |
| `HOST_COOLDOWN_MIN` | `10` | Minuter innan samma webbplats kan skannas igen. |
| `MAX_CONCURRENT` | `4` | Samtidiga skanningar. |
| `DAILY_CAP` | `2000` | Skanningar per dygn totalt. |
| `BLOCKLIST` | tom | Spärrade domäner, kommaseparerade (fungerar utan disk). |
| `ENABLE_WHOAMI` | tom | `true` visar `/api/whoami` med den klient-IP servern ser. Använd bara vid driftsättning. |
| `BLOCKLIST_FILE` | tom | Fil med spärrade domäner (en per rad, gäller även underdomäner). Se `blocklist.example.txt`. |
| `LOG_HOSTS` | `true` | `false` loggar inte värdnamn. |
| `CONTACT` | tom | E-post som visas i `/.well-known/security.txt`. |

## Så fungerar ägarverifieringen

Ägaren lägger in en TXT-post `_cbom-verify.<domän>` med värdet `cbom-verify=<token>`. Token härleds från `VERIFY_SECRET` och domänen, så servern behöver inte lagra något. Posten gäller även underdomäner. Webbsidan visar rätt värde när någon försöker skanna en ej verifierad domän.

## Skydd som finns inbyggda

- Bara publika värdnamn (inga IP-adresser, inga interna toppdomäner) och bara port 443.
- Alla adresser som värdnamnet pekar på måste vara publika. Skanningen ansluter sedan till den kontrollerade adressen (skydd mot DNS-rebinding och SSRF).
- Hastighetsgränser per IP, per webbplats och per dygn, samt tak för samtidiga skanningar.
- Spärrlista, kort loggning med hashad IP och inga sparade resultat.
- Pauser mellan handskakningarna, och inga HTTP-anrop eller sårbarhetstester.

## Checklista före publik lansering

- [ ] Jurist har granskat `web/villkor.html`, `web/integritet.html` och `web/om-skannern.html`, och alla `[platshållare]` är ifyllda.
- [ ] Hostingleverantörens användarvillkor tillåter den här typen av trafik (be om godkännande vid behov).
- [ ] Fast utgående IP-adress med omvänt DNS-namn som pekar på tjänsten, och adresserna står på sidan Om skannern.
- [ ] Brevlåda för spärr- och missbruksärenden som bevakas, och en rutin för att lägga till domäner i spärrlistan.
- [ ] Biträdesavtal med hostingleverantören, och lagringstid för loggar satt (och verkligen tillämpad).
- [ ] `MODE=verified` vid lansering. Öppet läge först efter juridisk bedömning.
- [ ] Testkört mot egna domäner: verifiering, spärr, hastighetsgräns och att interna adresser nekas.

## Tester

```
go vet ./... && go test ./...
```
