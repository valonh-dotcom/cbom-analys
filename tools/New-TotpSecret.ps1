<#
.SYNOPSIS
  Skapar en hemlig nyckel för en autentiseringsapp (Google Authenticator, Microsoft Authenticator)
  till admin i CBOM-analys. Kör den på din egen dator. Nyckeln skickas ingenstans.

.EXAMPLE
  .\tools\New-TotpSecret.ps1 -Email admin@techstage.se
#>
param(
    [Parameter(Mandatory = $true)][string]$Email
)

$Email = $Email.Trim().ToLowerInvariant()
if ($Email -notmatch '^[^@\s:,]+@[^@\s:,]+\.[^@\s:,]+$') {
    Write-Error "Ange en giltig e-postadress."
    exit 1
}

# 20 slumpmässiga byte (160 bitar) från operativsystemets kryptografiska slumptalsgenerator.
$bytes = New-Object byte[] 20
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$rng.Dispose()

# Base32 (RFC 4648) utan utfyllnad: 160 bitar blir exakt 32 tecken.
$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
$bits = ($bytes | ForEach-Object { [Convert]::ToString($_, 2).PadLeft(8, '0') }) -join ''
$key = -join (0..(($bits.Length / 5) - 1) | ForEach-Object { $alphabet[[Convert]::ToInt32($bits.Substring($_ * 5, 5), 2)] })
[Array]::Clear($bytes, 0, $bytes.Length)

$grouped = ($key -split '(.{4})' | Where-Object { $_ }) -join ' '
$label = [Uri]::EscapeDataString("CBOM-analys:$Email")
$uri = "otpauth://totp/${label}?secret=$key&issuer=CBOM-analys&algorithm=SHA1&digits=6&period=30"

Write-Host ""
Write-Host "1. Lägg till kontot i appen: välj 'Ange en installationsnyckel' (Google) eller"
Write-Host "   'Lägg till konto > Annat konto > Ange kod manuellt' (Microsoft)."
Write-Host "   Konto:  CBOM-analys ($Email)"
Write-Host "   Nyckel: $grouped"
Write-Host "   Typ:    tidsbaserad"
Write-Host ""
Write-Host "2. Lägg till i Render (Environment), en post per administratör, kommaseparerade:"
Write-Host "   ADMIN_TOTP = ${Email}:$key"
Write-Host ""
Write-Host "3. Spara nyckeln i en lösenordshanterare som reserv. Klistra aldrig in den i chattar,"
Write-Host "   e-post eller QR-kodsidor på nätet."
Write-Host ""
Write-Host "otpauth-länk (för egen QR-kod med ett lokalt verktyg):"
Write-Host "   $uri"
Write-Host ""
