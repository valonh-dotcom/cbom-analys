# Dataskydd (GDPR): vad som lagras och hur det hanteras

*Underlag, inte juridisk rådgivning. Låt en jurist eller dataskyddsombud bekräfta bedömningarna, särskilt de punkter som är markerade med [Jurist].*

## 1. Vilka uppgifter finns, var och hur länge

| Uppgift | Var | Varför | Lagringstid |
|---|---|---|---|
| Namn, e-postadress | Historiken (Upstash, fil eller minne) | Identifiera vem som begärt en skanning, svara ägare som frågar, förhindra missbruk | `RETENTION_DAYS` (30 dagar), gallras automatiskt |
| IP-adress | Historiken, i klartext (standard, IPv6 som /64) eller som hash (`LOG_IP=hash`) | Missbruksskydd, spårbarhet och svar på klagomål | Samma som ovan |
| Skannad domän, tid, resultat | Historiken | Kunna svara ägare av skannade system | Samma som ovan |
| Nyckel för autentiseringsapp (krypterad) och e-postadress | Upstash | Tvåstegsverifiering för administratörer och kunder | Tills appen nollställs eller kontot tas bort |
| Kundkonto: e-post, namn eller företag, anteckning, status, skapad av, senaste inloggning | Upstash | Avtal med kunden (artikel 6.1 b) | Så länge kontot finns; raderas direkt med kontot |
| Engångskod (hash) och e-postadress | Serverns minne | Verifiera e-post | 15 minuter, försvinner vid omstart |
| Hastighetsgränser (hashad IP och e-post) | Serverns minne | Förhindra missbruk | Högst en timme, försvinner vid omstart |
| Skickade e-postmeddelanden | E-postleverantören (Brevo) | Leverera koden | Enligt leverantörens regler [kontrollera] |
| Nätverks- och förfrågningsloggar | Hostingleverantören (Render) | Drift och säkerhet | Enligt leverantörens regler [kontrollera] |
| Språkval | Användarens webbläsare (sessionStorage) | Visa rätt språk | Tills fliken stängs |
| Adminsession | Administratörens webbläsare (sessionStorage) | Inloggning | Tills fliken stängs, högst 30 minuter |

Tjänstens egen standardlogg (stdout) innehåller **inga** namn eller e-postadresser: bara hashad IP-adress, ett hashat id och resultatkoder. Skanningsresultaten sparas inte. Inga cookies används.

## 2. Hur principerna i GDPR (artikel 5) uppfylls

- **Uppgiftsminimering:** bara namn, e-post, IP (hashad som standard), domän, tid och resultat. Namnet är begränsat till bokstäver.
- **Lagringsbegränsning:** automatisk gallring efter `RETENTION_DAYS`, både i minnet, filen och databasen.
- **Integritet och konfidentialitet:** krypterad överföring, adminåtkomst med engångskod via e-post, adminåtgärder loggas, hashade IP-adresser i standardloggen, hemligheter bara som miljövariabler.
- **Öppenhet:** integritetspolicy på svenska och engelska (`/integritet.html`, `/privacy.html`).
- **Rättslig grund:** berättigat intresse (artikel 6.1 f): tillhandahålla tjänsten, säkerhet och missbruksskydd, samt att kunna svara på frågor från ägare av skannade system. [Jurist: bekräfta intresseavvägningen.]

## 3. Registrerades rättigheter: rutin

Begäran kommer till info@techstage.se. Normalt svar inom en månad.

1. Bekräfta identiteten (svar från samma e-postadress eller motsvarande).
2. Logga in på `/admin.html`, fliken **Dataskydd**.
3. **Tillgång (artikel 15):** fyll i e-post, IP och/eller domän, klicka **Visa träffar** och **Ladda ner träffar (CSV)**. Skicka även information om ändamål, mottagare och lagringstid (finns i integritetspolicyn).
4. **Radering (artikel 17):** klicka **Radera träffar**. Raderingen tar bort posterna ur historiken (minne, fil och Upstash) och väntande koder. Radering och rättelse av uppgifter hos biträden (Render, Brevo, Upstash) sker enligt deras rutiner. Begär det där vid behov.
5. Adminloggen (vem som gjort vilken åtgärd) sparas som ansvarsloggning och innehåller inte uppgifter om den registrerade. Raderingen loggas utan personuppgifter.
6. Invändning (artikel 21): bedöm och, om den godtas, radera och lägg domänen eller adressen på spärrlistan.

## 4. Biträden och överföringar

- Hosting: Render (region Frankfurt). Biträdesavtal: [teckna/kontrollera].
- E-post: Brevo. Biträdesavtal: [teckna/kontrollera], samt var uppgifterna behandlas.
- Databas för historik: Upstash (välj EU-region). Biträdesavtal: [teckna/kontrollera].
- Överföring utanför EU/EES: [kontrollera leverantörernas villkor och skyddsåtgärder].

## 5. Öppna punkter (att bekräfta eller göra)

- [ ] Biträdesavtal med Render, Brevo och Upstash, och uppdaterade namn i integritetspolicyn.
- [ ] Kontrollera leverantörernas lagringstider för loggar och skickad e-post, och ange dem i policyn.
- [ ] Jurist: intresseavvägning, ansvarsklausuler och om en konsekvensbedömning (DPIA) behövs.
- [ ] Förteckning över behandlingar (artikel 30), om kravet gäller er.
- [ ] Rutin för personuppgiftsincidenter (anmälan till IMY inom 72 timmar när det krävs).
- [ ] `LOG_IP=plain` är standard (IP i klartext i historiken). Välj `hash` om du hellre vill pseudonymisera, och uppdatera då policyn.
