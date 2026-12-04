# Säkerhet

## Rapportera en sårbarhet

Skapa **inte** ett publikt ärende för säkerhetsproblem. Använd i stället fliken **Security → Report a vulnerability** i detta repo (privat rapportering via GitHub), så kan vi åtgärda det innan det publiceras.

## Hur verktyget är byggt

- Den lokala servern (`Start-CbomApp.ps1`) lyssnar bara på `localhost`, och nekar anrop vars Host- eller Origin-huvud inte stämmer.
- Skanningsmål valideras som `värdnamn:port` innan de skickas vidare.
- Verktyget läser bara metadata om certifikat, aldrig privata nycklar.
- Webbsidan skickar inga uppgifter till externa tjänster.

## Ansvarsfull användning

Skanna endast system du äger eller har tillstånd att testa.
