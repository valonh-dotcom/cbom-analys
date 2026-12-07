# CBOM-analys (testversion)

Verktyg för att kartlägga kryptografin bakom en webbplats: TLS-versioner, cipher suites, certifikat och beredskap för post-kvantkryptografi (PQC). Resultatet bedöms (säker, varning, osäker) med rekommendationer och källor (NIST, IETF m.fl.) och kan exporteras som CycloneDX 1.6 (CBOM).

**Webbsidan (analys, jämförelse, export):** https://\<användarnamn\>.github.io/cbom-analys/
Där kan du läsa in CBOM-filer direkt i webbläsaren. Skanning av webbplatser kräver den lokala appen nedan.

## Kom igång (Windows)

1. Ladda ner senaste zip-filen under **Releases** och kontrollera kontrollsumman mot `SHA256SUMS.txt`.
2. Packa upp och dubbelklicka på **CbomApp.cmd**. Webbläsaren öppnas på http://localhost:8787.
3. Skriv in en webbplats, till exempel `example.org`, och klicka **Skanna**.

Föredrar du läsbar kod? Kör `CbomApp.ps1` med PowerShell (högerklick, "Kör med PowerShell"). Det är den varianten vi rekommenderar om ditt antivirus reagerar på CbomApp.cmd, som packar upp inbäddad kod.

## Publik tjänst

Vill du driva en webbtjänst som skannar åt andra? Se [server/README.md](server/README.md). Den kräver ägarverifiering via DNS som standard, och juridisk granskning innan lansering.

Dataskydd: se [GDPR.md](GDPR.md).

## Krav

- Windows 10/11 med PowerShell 5.1 eller senare.
- Valfritt för PQC-testet: OpenSSL 3.5 eller senare, till exempel `winget install -e --id ShiningLight.OpenSSL.LTS.Light`. Utan OpenSSL fungerar skanningen men PQC visas som "not-tested".

## Filer

| Fil | Innehåll |
|---|---|
| `CbomApp.cmd` | Allt-i-ett, dubbelklicka för att starta |
| `CbomApp.ps1` | Samma som ovan som läsbart PowerShell-skript |
| `Scan-Cbom.ps1` | Själva skannern (kan köras fristående, skapar CBOM-JSON) |
| `Start-CbomApp.ps1` | Lokal server som kopplar webbsidan till skannern |
| `cbom-analys.html` | Webbsidan |

## Begränsningar

- Skanningen testar vad din dators Windows/.NET-klient kan förhandla. Om Windows har stängt av TLS 1.0/1.1 betyder "stöds ej" inte alltid att servern nekar dem.
- .NET visar inte vilken nyckelutbytesgrupp som valdes, så PQC testas separat via OpenSSL (X25519MLKEM768).
- Bedömningarna är vägledning och inga garantier eller juridiska krav. En skanning täcker bara det som går att nå utifrån.

## Säkerhet och integritet

- Analysen sker lokalt. Webbsidan skickar inga uppgifter till någon tjänst, och den lokala servern lyssnar bara på localhost och nekar anrop från andra webbplatser. Se [SECURITY.md](SECURITY.md).
- Verktyget läser bara metadata om certifikat, aldrig privata nycklar.
- **Skanna endast system du äger eller har tillstånd att testa.**

## Utveckling

Källor: `src/` (PowerShell) och `docs/index.html` (webbsidan, publiceras med GitHub Pages). Bygg distributionen med:

```
python tools/build.py
```

Resultatet hamnar i `dist/`. Vid en tagg som `v0.1.0` bygger GitHub Actions paketet och skapar en release automatiskt. Se även [CHANGELOG.md](CHANGELOG.md).

## Återkoppling

Öppna ett ärende med mallen **Testrapport eller felrapport**.

## Licens

MIT, se [LICENSE](LICENSE).
