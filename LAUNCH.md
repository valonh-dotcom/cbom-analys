# Checklista före publik testversion

Bocka av innan du delar länken med allmänheten.

## 1. Bygge och drift
- [ ] GitHub Actions är gröna (Go-bygget, `go vet`, `go test`, PowerShell-kontrollen). Servern är aldrig kompilerad av mig, så detta är den första riktiga kontrollen.
- [ ] Tjänsten är *Live* i Render och `https://<din-tjänst>/healthz` svarar `ok`.
- [ ] `ENABLE_WHOAMI` är **av** (inte `true`) och `TRUST_PROXY_HEADER` är verifierad (olika IP från olika enheter).
- [ ] `VERIFY_SECRET` är satt och ändras aldrig. `ADMIN_EMAILS` är satt. `ADMIN_MFA=required`, Upstash kopplat och alla administratörer har registrerat sin app (se RENDER.md avsnitt 14). `ADMIN_TOKEN` är tom.
- [ ] `EMAIL_POLICY` är satt som du vill (`domain` eller `all`). `CONTACT=info@techstage.se`.
- [ ] Upstash är kopplat: admin-sidan visar "Sparas permanent i Upstash". Starta om tjänsten och kontrollera att historik och spärrar finns kvar.
- [ ] Egen domän och HTTPS fungerar, och `/admin.html` kräver inloggning.
- [ ] Plan: gratisplanen vilar vid inaktivitet, så första besökaren väntar. Överväg en betald plan för en publik test.

## 2. E-post
- [ ] Brevo: avsändardomänen är autentiserad (SPF, DKIM, DMARC) och koder landar i inkorgen hos Gmail och Outlook, inte i skräpposten.
- [ ] `MAIL_DAILY_CAP` ligger under Brevos dagsgräns. En angripare kan annars fylla dagens tak och hindra andra från att verifiera. Följ upp, och överväg captcha eller lägre gränser om det händer.

## 3. Säkerhetstester (gör dem själv mot den publicerade sidan)
- [ ] `localhost`, `127.0.0.1`, `10.0.0.1`, `intern.local` och en IP-adress nekas.
- [ ] En domän som pekar på en privat adress nekas ("inte publik").
- [ ] Namnfältet med `<script>` nekas. Fel kod sex gånger spärrar koden.
- [ ] Många snabba skanningar ger "för många", och samma domän två gånger ger väntetid.
- [ ] En spärrad domän (lägg in en testdomän) kan varken få kod eller skannas.
- [ ] Admin: utan inloggning syns ingen data, och dataskyddsfliken hittar och raderar en testpost.

## 4. Juridik och dataskydd (se `GDPR.md`)
- [ ] En jurist har läst villkor och integritetspolicy (svenska och engelska).
- [ ] Biträdesavtal med Render, Brevo och Upstash, och kontroll av deras lagringstider för loggar och skickad e-post.
- [ ] Kontrollera med jurist om lagen om elektronisk handel kräver att organisationsnummer och adress anges för tjänsten.
- [ ] Rutinen för begäranden är provad: någon bevakar info@techstage.se, kan spärra en domän inom 2 arbetsdagar och radera uppgifter inom 30 dagar.
- [ ] Du vet vad `EMAIL_POLICY=all` innebär: vem som helst får skanna vilken publik webbplats som helst. Spärrlistan och Om skannern är då det som skyddar ägare.

## 5. Efter lansering
- [ ] Kolla Render-loggen och admin-historiken första dagarna (fel, missbruk, klagomål).
- [ ] Sätt upp övervakning av `/healthz` och Render-aviseringar.
- [ ] Notera version och ändringar i `CHANGELOG.md`.
