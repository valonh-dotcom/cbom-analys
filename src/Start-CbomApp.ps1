<#
.SYNOPSIS
  Startar CBOM-analys lokalt, så att webbsidan kan skanna en webbplats direkt.

.DESCRIPTION
  Servern lyssnar bara på localhost och gör två saker:
    /            ger webbappen (cbom-analys.html)
    /api/scan    kör Scan-Cbom.ps1 mot ett mål (host:port) och returnerar CBOM-JSON

  Lägg Start-CbomApp.ps1, Scan-Cbom.ps1 och cbom-analys.html i samma mapp.
  Webbläsaren kan inte själv göra TLS-handskakningar, därför behövs den här runnern.

.EXAMPLE
  .\Start-CbomApp.ps1
  .\Start-CbomApp.ps1 -Port 9000 -OpenSslPath "C:\Program Files\OpenSSL\bin\openssl.exe"
#>
[CmdletBinding()]
param(
    [int]$Port = 8787,
    [string]$ScanScript = (Join-Path $PSScriptRoot "Scan-Cbom.ps1"),
    [string]$HtmlFile = (Join-Path $PSScriptRoot "cbom-analys.html"),
    [string]$OpenSslPath = "openssl"
)

foreach ($f in @($ScanScript, $HtmlFile)) {
    if (-not (Test-Path $f)) { Write-Error "Hittar inte $f"; exit 1 }
}

$origin = "http://localhost:$Port"
$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add("$origin/")
$listener.Start()
Write-Host "CBOM-analys körs på $origin (Ctrl+C för att avsluta)"
Start-Process $origin

function Send-Response {
    param($Ctx, [int]$Code, [string]$Type, [string]$Body)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
    $Ctx.Response.StatusCode = $Code
    $Ctx.Response.ContentType = $Type
    $Ctx.Response.ContentLength64 = $bytes.Length
    $Ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $Ctx.Response.OutputStream.Close()
}

function Send-Error {
    param($Ctx, [int]$Code, [string]$Text)
    Send-Response $Ctx $Code "application/json; charset=utf-8" (@{ error = $Text } | ConvertTo-Json -Compress)
}

try {
    while ($listener.IsListening) {
        $ctx = $listener.GetContext()
        try {
            $req = $ctx.Request

            # Skydd: andra webbsidor ska inte kunna styra skannern via webbläsaren.
            $hostOk = ($req.Headers["Host"] -eq "localhost:$Port")
            $reqOrigin = $req.Headers["Origin"]
            if (-not $hostOk -or ($reqOrigin -and $reqOrigin -ne $origin)) {
                Send-Error $ctx 403 "Förbjudet"
                continue
            }

            $path = $req.Url.AbsolutePath

            if ($path -eq "/") {
                Send-Response $ctx 200 "text/html; charset=utf-8" ([System.IO.File]::ReadAllText($HtmlFile))
                continue
            }

            if ($path -eq "/api/scan") {
                $target = $req.QueryString["target"]
                if ($target -notmatch '^[A-Za-z0-9._-]+:\d{1,5}$') {
                    Send-Error $ctx 400 "Ogiltigt mål. Använd formatet host:port."
                    continue
                }
                $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("cbom-" + [guid]::NewGuid().ToString() + ".json")
                try {
                    Write-Host "Skannar $target ..."
                    $scanArgs = @{ Targets = @($target); OutFile = $tmp; OpenSslPath = $OpenSslPath }
                    if ($req.QueryString["pqc"] -eq "1") { $scanArgs["ProbePqc"] = $true }
                    & $ScanScript @scanArgs *> $null
                    if (Test-Path $tmp) {
                        Send-Response $ctx 200 "application/json; charset=utf-8" ([System.IO.File]::ReadAllText($tmp))
                    }
                    else {
                        Send-Error $ctx 500 "Skanningen gav ingen utdata."
                    }
                }
                finally {
                    Remove-Item $tmp -ErrorAction SilentlyContinue
                }
                continue
            }

            Send-Response $ctx 404 "text/plain; charset=utf-8" "Hittades inte"
        }
        catch {
            try { Send-Error $ctx 500 $_.Exception.Message } catch {}
        }
    }
}
finally {
    $listener.Stop()
}
