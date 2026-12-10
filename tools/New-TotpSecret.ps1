<#
.SYNOPSIS
  Skapar nycklar för autentiseringsappen (Google Authenticator, Microsoft Authenticator)
  till admin i CBOM-analys, en per administratör, och ger raden till ADMIN_TOTP i Render.
  Kör det på din egen dator. Nycklarna skickas ingenstans.

.EXAMPLE
  .\New-TotpSecret.ps1 -Email admin@techstage.se

.EXAMPLE
  .\New-TotpSecret.ps1 -Email "anna@foretag.se,bo@foretag.se,cecilia@foretag.se"
#>
param(
    [Parameter(Mandatory = $true)][string[]]$Email,
    [switch]$NoClipboard
)

# Tål både -Email a,b,c och -Email "a,b,c" (så kommer det in via powershell -File).
$emails = @($Email | ForEach-Object { $_ -split '[,;\s]+' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
if ($emails.Count -eq 0) {
    Write-Error "Ange minst en e-postadress."
    exit 1
}
foreach ($e in $emails) {
    if ($e -notmatch '^[^@\s:,;]+@[^@\s:,;]+\.[^@\s:,;]+$') {
        Write-Error "Ogiltig e-postadress: $e"
        exit 1
    }
}

function New-TotpKey {
    # 20 slumpmässiga byte (160 bitar) från operativsystemets kryptografiska slumptalsgenerator.
    $bytes = New-Object byte[] 20
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    # Base32 (RFC 4648) utan utfyllnad: 160 bitar blir exakt 32 tecken.
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
    $bits = ($bytes | ForEach-Object { [Convert]::ToString($_, 2).PadLeft(8, '0') }) -join ''
    [Array]::Clear($bytes, 0, $bytes.Length)
    return -join (0..(($bits.Length / 5) - 1) | ForEach-Object { $alphabet[[Convert]::ToInt32($bits.Substring($_ * 5, 5), 2)] })
}

$entries = @()
$n = 0
foreach ($e in $emails) {
    $n++
    $key = New-TotpKey
    $entries += "${e}:$key"
    $grouped = ($key -split '(.{4})' | Where-Object { $_ }) -join ' '
    $label = [Uri]::EscapeDataString("CBOM-analys:$e")
    Write-Host ""
    Write-Host "=== Administratör $n av $($emails.Count): $e ==="
    Write-Host "  Lägg in i appen (Google: + > Ange en installationsnyckel,"
    Write-Host "  Microsoft: + > Annat konto > Ange kod manuellt), typ tidsbaserad:"
    Write-Host "  Konto:  CBOM-analys ($e)"
    Write-Host "  Nyckel: $grouped"
    Write-Host "  otpauth-länk: otpauth://totp/${label}?secret=$key&issuer=CBOM-analys&algorithm=SHA1&digits=6&period=30"
}

$totp = $entries -join ','
Write-Host ""
Write-Host "=== Till Render (Environment) ==="
Write-Host "Key:   ADMIN_EMAILS"
Write-Host "Value: $($emails -join ',')"
Write-Host ""
Write-Host "Key:   ADMIN_TOTP"
Write-Host "Value: $totp"
Write-Host ""
Write-Host "ADMIN_TOTP = $totp"
if (-not $NoClipboard) {
    try {
        Set-Clipboard -Value $totp
        Write-Host ""
        Write-Host "Värdet för ADMIN_TOTP är kopierat till urklipp. Klistra in det i Render."
    } catch {
        Write-Host "(Kunde inte kopiera till urklipp. Markera och kopiera raden ovan.)"
    }
}
Write-Host ""
Write-Host "Viktigt:"
Write-Host "- Varje administratör ska bara få sin egen nyckel. Ge den personligen eller via"
Write-Host "  en lösenordshanterare, aldrig i e-post, chatt eller som skärmbild."
Write-Host "- Spara nycklarna i en lösenordshanterare som reserv och stäng sedan fönstret."
Write-Host "- Kör du skriptet igen blir alla nycklar nya, och då måste appar och Render uppdateras."
Write-Host ""
