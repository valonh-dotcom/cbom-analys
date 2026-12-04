<#
.SYNOPSIS
  Enkel TLS-skanner som skapar en CBOM (CycloneDX 1.6, JSON).

.DESCRIPTION
  För varje mål (host eller host:port) testas vilka TLS-versioner som godtas,
  vilken cipher suite som förhandlas och vilket certifikat servern visar.
  Resultatet skrivs som CycloneDX-JSON med kryptografiska tillgångar
  (protokoll, certifikat, algoritmer, nyckelmaterial).

  Med -ProbePqc testas dessutom hybridgruppen X25519MLKEM768 via OpenSSL
  (kräver OpenSSL 3.5 eller senare i PATH, eller angiven med -OpenSslPath).

  BEGRÄNSNINGAR (läs detta):
  - Skannern testar det Windows/.NET-klienten själv kan förhandla. Om klientens
    OS har stängt av TLS 1.0/1.1 (vanligt) betyder "stöds ej" inte alltid att
    servern nekar. TLS 1.3 kräver Windows 11 / Server 2022 eller senare och en
    .NET-version som stöder det.
  - .NET visar inte vilken nyckelutbytesgrupp som valdes. PQC testas därför
    bara via OpenSSL-proben.
  - Skanna bara system du har tillstånd att testa.

.PARAMETER Targets
  En eller flera mål, t.ex. "example.com","intern.local:8443".

.PARAMETER TargetFile
  Textfil med ett mål per rad. Rader som börjar med # ignoreras.

.PARAMETER OutFile
  Utfil för CBOM-JSON. Standard: .\cbom.json

.PARAMETER TimeoutSeconds
  Timeout per anslutning. Standard: 5

.PARAMETER ProbePqc
  Testa X25519MLKEM768 med OpenSSL.

.PARAMETER OpenSslPath
  Sökväg till openssl. Standard: openssl

.EXAMPLE
  .\Scan-Cbom.ps1 -Targets "example.com" -OutFile cbom.json

.EXAMPLE
  .\Scan-Cbom.ps1 -TargetFile .\targets.txt -ProbePqc
#>
[CmdletBinding()]
param(
    [string[]]$Targets,
    [string]$TargetFile,
    [string]$OutFile = ".\cbom.json",
    [int]$TimeoutSeconds = 5,
    [switch]$ProbePqc,
    [string]$OpenSslPath = "openssl"
)

$TimeoutMs = $TimeoutSeconds * 1000
$script:Components = New-Object System.Collections.Generic.List[object]
$script:Seen = @{}

# ---------------------------------------------------------------------------
# Hjälpfunktioner för CycloneDX
# ---------------------------------------------------------------------------

function ConvertTo-Ref {
    param([string]$Text)
    return ($Text -replace '[^A-Za-z0-9_.:\-]', '_')
}

function Add-Component {
    param([System.Collections.IDictionary]$Component)
    $ref = $Component["bom-ref"]
    if (-not $script:Seen.ContainsKey($ref)) {
        $script:Seen[$ref] = $true
        $script:Components.Add($Component)
    }
    return $ref
}

function Add-Algorithm {
    param(
        [string]$Name,
        [string]$Primitive,
        [string]$ParameterSet,
        [string]$Curve,
        [string]$Oid,
        [bool]$QuantumVulnerable,
        [int]$QuantumLevel = -1
    )
    $ref = "crypto/algorithm/" + (ConvertTo-Ref $Name)
    $algoProps = [ordered]@{ primitive = $Primitive }
    if ($ParameterSet) { $algoProps["parameterSetIdentifier"] = $ParameterSet }
    if ($Curve) { $algoProps["curve"] = $Curve }
    if ($QuantumLevel -ge 0) { $algoProps["nistQuantumSecurityLevel"] = $QuantumLevel }

    $crypto = [ordered]@{
        assetType           = "algorithm"
        algorithmProperties = $algoProps
    }
    if ($Oid) { $crypto["oid"] = $Oid }

    $comp = [ordered]@{
        type             = "cryptographic-asset"
        "bom-ref"        = $ref
        name             = $Name
        cryptoProperties = $crypto
        properties       = @(
            [ordered]@{ name = "cbom-scan:quantum-vulnerable"; value = $QuantumVulnerable.ToString().ToLower() }
        )
    }
    [void](Add-Component $comp)
    return $ref
}

function Add-CertificateAssets {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)

    # Signaturalgoritm
    $sigName = $Cert.SignatureAlgorithm.FriendlyName
    if (-not $sigName) { $sigName = $Cert.SignatureAlgorithm.Value }
    $sigVuln = [bool]($sigName -match 'RSA|ECDSA|DSA')
    $sigRef = Add-Algorithm -Name $sigName -Primitive "signature" `
        -Oid $Cert.SignatureAlgorithm.Value -QuantumVulnerable $sigVuln

    # Publik nyckel
    $keyOid = $Cert.PublicKey.Oid
    $rsa = $null
    $ec = $null
    try { $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert) } catch {}
    try { $ec = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Cert) } catch {}

    $keyLabel = $keyOid.FriendlyName
    $keyBits = 0
    if ($rsa) {
        $keyBits = $rsa.KeySize
        $pkAlgName = "RSA-$keyBits"
        $pkAlgRef = Add-Algorithm -Name $pkAlgName -Primitive "pke" -ParameterSet "$keyBits" `
            -Oid $keyOid.Value -QuantumVulnerable $true
        $keyLabel = $pkAlgName
    }
    elseif ($ec) {
        $keyBits = $ec.KeySize
        $curve = $null
        try {
            $ecp = $ec.ExportParameters($false)
            $curve = $ecp.Curve.Oid.FriendlyName
            if (-not $curve) { $curve = $ecp.Curve.Oid.Value }
        }
        catch {}
        if ($curve) { $pkAlgName = "ECDSA-$curve" } else { $pkAlgName = "ECDSA-$keyBits" }
        $pkAlgRef = Add-Algorithm -Name $pkAlgName -Primitive "signature" -Curve $curve `
            -Oid $keyOid.Value -QuantumVulnerable $true
        $keyLabel = $pkAlgName
    }
    else {
        if (-not $keyLabel) { $keyLabel = $keyOid.Value }
        $pkAlgName = "$keyLabel"
        $pkAlgRef = Add-Algorithm -Name $pkAlgName -Primitive "unknown" `
            -Oid $keyOid.Value -QuantumVulnerable $false
    }

    # Nyckelmaterial (publik nyckel)
    $keyRef = "crypto/key/" + (ConvertTo-Ref $Cert.Thumbprint)
    $keyProps = [ordered]@{
        type         = "public-key"
        algorithmRef = $pkAlgRef
    }
    if ($keyBits -gt 0) { $keyProps["size"] = $keyBits }
    $keyComp = [ordered]@{
        type             = "cryptographic-asset"
        "bom-ref"        = $keyRef
        name             = "Public key ($keyLabel)"
        cryptoProperties = [ordered]@{
            assetType                    = "related-crypto-material"
            relatedCryptoMaterialProperties = $keyProps
        }
    }
    [void](Add-Component $keyComp)

    # Certifikat
    $certRef = "crypto/certificate/" + (ConvertTo-Ref $Cert.Thumbprint)
    $certName = $Cert.Subject
    if (-not $certName) { $certName = $Cert.Thumbprint }
    $fmt = "yyyy-MM-ddTHH:mm:ssZ"
    $certComp = [ordered]@{
        type             = "cryptographic-asset"
        "bom-ref"        = $certRef
        name             = $certName
        cryptoProperties = [ordered]@{
            assetType             = "certificate"
            certificateProperties = [ordered]@{
                subjectName           = $Cert.Subject
                issuerName            = $Cert.Issuer
                notValidBefore        = $Cert.NotBefore.ToUniversalTime().ToString($fmt)
                notValidAfter         = $Cert.NotAfter.ToUniversalTime().ToString($fmt)
                signatureAlgorithmRef = $sigRef
                subjectPublicKeyRef   = $keyRef
                certificateFormat     = "X.509"
            }
        }
    }
    [void](Add-Component $certComp)

    return @{
        Ref      = $certRef
        Refs     = @($certRef, $keyRef, $sigRef, $pkAlgRef)
        KeyLabel = $keyLabel
        Sig      = $sigName
        NotAfter = $Cert.NotAfter
    }
}

# ---------------------------------------------------------------------------
# TLS-probe via SslStream
# ---------------------------------------------------------------------------

function Test-TlsVersion {
    param(
        [string]$TargetHost,
        [int]$Port,
        [System.Security.Authentication.SslProtocols]$Protocol
    )
    $res = @{ Supported = $false; Cipher = $null; Cert = $null; Error = $null }
    $tcp = New-Object System.Net.Sockets.TcpClient
    $ssl = $null
    try {
        $iar = $tcp.BeginConnect($TargetHost, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs)) { throw "Timeout vid anslutning" }
        $tcp.EndConnect($iar)
        $tcp.ReceiveTimeout = $TimeoutMs
        $tcp.SendTimeout = $TimeoutMs

        # Vi inventerar bara, så certifikatet valideras inte här.
        $cb = [System.Net.Security.RemoteCertificateValidationCallback] { param($s, $c, $ch, $e) $true }
        $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, $cb)
        $coll = New-Object System.Security.Cryptography.X509Certificates.X509CertificateCollection
        $ssl.AuthenticateAsClient($TargetHost, $coll, $Protocol, $false)

        $res.Supported = $true

        $cipher = $null
        $prop = $ssl.PSObject.Properties['NegotiatedCipherSuite']
        if ($prop -and $null -ne $prop.Value) { $cipher = $prop.Value.ToString() }
        if (-not $cipher) {
            # Äldre .NET Framework: ingen suite, bara delar
            $cipher = "{0}-{1} / kex {2} / {3}" -f $ssl.CipherAlgorithm, $ssl.CipherStrength, $ssl.KeyExchangeAlgorithm, $ssl.HashAlgorithm
        }
        $res.Cipher = $cipher

        if ($ssl.RemoteCertificate) {
            $res.Cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $ssl.RemoteCertificate
        }
    }
    catch {
        $res.Error = $_.Exception.Message
    }
    finally {
        if ($ssl) { $ssl.Dispose() }
        $tcp.Close()
    }
    return $res
}

# ---------------------------------------------------------------------------
# PQC-probe via OpenSSL
# ---------------------------------------------------------------------------

function Get-OpenSslVersion {
    try {
        $v = (& $OpenSslPath version 2>&1 | Out-String)
        if ($v -match 'OpenSSL\s+(\d+)\.(\d+)') {
            return [version]("{0}.{1}" -f $Matches[1], $Matches[2])
        }
    }
    catch {}
    return $null
}

function Test-OpenSslHybrid {
    param([string]$TargetHost, [int]$Port)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $OpenSslPath
    $psi.Arguments = "s_client -connect ${TargetHost}:${Port} -servername $TargetHost -groups X25519MLKEM768 -tls1_3 -brief"
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true

    $proc = [System.Diagnostics.Process]::Start($psi)
    $proc.StandardInput.Close()
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit($TimeoutMs * 2)) {
        try { $proc.Kill() } catch {}
        return $false
    }
    $text = $outTask.Result + "`n" + $errTask.Result
    # Endast X25519MLKEM768 erbjuds, så en lyckad TLS 1.3-handskakning betyder att gruppen stöds.
    # Utdataformatet skiljer sig något mellan OpenSSL-versioner, därför matchas flera varianter.
    if (-not ($text -match 'CONNECTION ESTABLISHED|Protocol version:\s*TLSv1\.3|Negotiated TLS1\.3 group:')) { return $false }
    if ($text -match 'Negotiated TLS1\.3 group:\s*(\S+)') { return [bool]($Matches[1] -match 'MLKEM') }
    return $true
}

# ---------------------------------------------------------------------------
# Läs mål
# ---------------------------------------------------------------------------

$list = @()
if ($Targets) { $list += $Targets }
if ($TargetFile) {
    if (-not (Test-Path $TargetFile)) {
        Write-Error "Hittar inte $TargetFile"
        exit 1
    }
    $list += Get-Content $TargetFile | Where-Object { $_ -and -not $_.TrimStart().StartsWith("#") }
}
if ($list.Count -eq 0) {
    Write-Host "Ange mål med -Targets eller -TargetFile. Se Get-Help .\Scan-Cbom.ps1 -Full"
    exit 1
}

function Resolve-OpenSsl {
    if (Get-Command $OpenSslPath -ErrorAction SilentlyContinue) { return $OpenSslPath }
    $pf = $env:ProgramFiles
    $candidates = @(
        "$pf\OpenSSL-Win64\bin\openssl.exe",
        "$pf\OpenSSL\bin\openssl.exe",
        "$pf\Git\usr\bin\openssl.exe"
    ) + @(Get-ChildItem "$pf\FireDaemon OpenSSL*\bin\openssl.exe" -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | ForEach-Object { $_.FullName })
    foreach ($c in $candidates) { if (Test-Path $c) { return $c } }
    return $OpenSslPath
}

$pqcAvailable = $false
if ($ProbePqc) {
    $OpenSslPath = Resolve-OpenSsl
    $ver = Get-OpenSslVersion
    if ($null -eq $ver) {
        Write-Warning "OpenSSL hittades inte. PQC-proben hoppas över."
    }
    elseif ($ver -lt [version]"3.5") {
        Write-Warning "OpenSSL $ver saknar stöd för X25519MLKEM768 (kräver 3.5+). PQC-proben hoppas över."
    }
    else {
        $pqcAvailable = $true
    }
}

# TLS-versioner att testa (numeriska värden fungerar även om enum-namnet saknas)
$protocols = @(
    @{ Label = "TLS 1.0"; Version = "1.0"; Value = [System.Security.Authentication.SslProtocols]192; Legacy = $true },
    @{ Label = "TLS 1.1"; Version = "1.1"; Value = [System.Security.Authentication.SslProtocols]768; Legacy = $true },
    @{ Label = "TLS 1.2"; Version = "1.2"; Value = [System.Security.Authentication.SslProtocols]3072; Legacy = $false },
    @{ Label = "TLS 1.3"; Version = "1.3"; Value = [System.Security.Authentication.SslProtocols]12288; Legacy = $false }
)

$dependencies = New-Object System.Collections.Generic.List[object]
$hostRefs = New-Object System.Collections.Generic.List[string]
$summary = New-Object System.Collections.Generic.List[object]

# ---------------------------------------------------------------------------
# Skanna
# ---------------------------------------------------------------------------

foreach ($entry in $list) {
    $entry = $entry.Trim()
    if ($entry -notmatch '^(?<h>[A-Za-z0-9._-]+)(:(?<p>\d{1,5}))?$') {
        Write-Warning "Ogiltigt mål hoppas över: $entry"
        continue
    }
    $h = $Matches['h']
    $port = 443
    if ($Matches['p']) { $port = [int]$Matches['p'] }

    Write-Host "Skannar ${h}:${port} ..."

    $hostRef = "host/" + (ConvertTo-Ref "$h-$port")
    $depRefs = New-Object System.Collections.Generic.List[string]
    $supportedLabels = New-Object System.Collections.Generic.List[string]
    $legacyFound = $false
    $certInfo = $null
    $firstCert = $null
    $lastError = $null

    # Testa nyaste först, så att certifikatet hämtas från den bästa förhandlingen
    for ($i = $protocols.Count - 1; $i -ge 0; $i--) {
        $p = $protocols[$i]
        $r = Test-TlsVersion -TargetHost $h -Port $port -Protocol $p.Value
        if ($r.Supported) {
            $supportedLabels.Add($p.Version)
            if ($p.Legacy) { $legacyFound = $true }
            if (-not $firstCert -and $r.Cert) { $firstCert = $r.Cert }

            $protoRef = "crypto/protocol/" + (ConvertTo-Ref "$h-$port-tls$($p.Version)")
            $protoComp = [ordered]@{
                type             = "cryptographic-asset"
                "bom-ref"        = $protoRef
                name             = "$($p.Label) on ${h}:${port}"
                cryptoProperties = [ordered]@{
                    assetType          = "protocol"
                    protocolProperties = [ordered]@{
                        type         = "tls"
                        version      = $p.Version
                        cipherSuites = @([ordered]@{ name = $r.Cipher })
                    }
                }
                properties       = @(
                    [ordered]@{ name = "cbom-scan:deprecated"; value = $p.Legacy.ToString().ToLower() }
                )
            }
            [void](Add-Component $protoComp)
            $depRefs.Add($protoRef)
        }
        elseif ($r.Error) {
            $lastError = $r.Error
        }
    }

    if ($supportedLabels.Count -eq 0) {
        Write-Warning "  Ingen TLS-version kunde förhandlas med ${h}:${port} ($lastError)"
    }

    if ($firstCert) {
        $certInfo = Add-CertificateAssets -Cert $firstCert
        foreach ($rf in $certInfo.Refs) { $depRefs.Add($rf) }
    }

    # PQC
    $pqcStatus = "not-tested"
    if ($pqcAvailable) {
        $hybrid = Test-OpenSslHybrid -TargetHost $h -Port $port
        if ($hybrid) {
            $pqcStatus = "supported"
            $kemRef = Add-Algorithm -Name "ML-KEM-768" -Primitive "kem" -ParameterSet "768" `
                -Oid "2.16.840.1.101.3.4.4.2" -QuantumVulnerable $false -QuantumLevel 3
            $x25519Ref = Add-Algorithm -Name "X25519" -Primitive "key-agree" -Curve "x25519" `
                -QuantumVulnerable $true
            $depRefs.Add($kemRef)
            $depRefs.Add($x25519Ref)
        }
        else {
            $pqcStatus = "not-supported"
        }
    }

    # Värdkomponent
    $hostComp = [ordered]@{
        type       = "application"
        "bom-ref"  = $hostRef
        name       = "${h}:${port}"
        properties = @(
            [ordered]@{ name = "cbom-scan:tls-versions"; value = ($supportedLabels -join ",") },
            [ordered]@{ name = "cbom-scan:legacy-tls"; value = $legacyFound.ToString().ToLower() },
            [ordered]@{ name = "cbom-scan:pqc-hybrid-kex"; value = $pqcStatus }
        )
    }
    [void](Add-Component $hostComp)
    $hostRefs.Add($hostRef)

    $dependencies.Add([ordered]@{
            ref       = $hostRef
            dependsOn = @($depRefs | Select-Object -Unique)
        })

    $expires = ""
    $keyText = ""
    if ($certInfo) {
        $expires = $certInfo.NotAfter.ToString("yyyy-MM-dd")
        $keyText = $certInfo.KeyLabel
    }
    $summary.Add([pscustomobject]@{
            Host    = "${h}:${port}"
            TLS     = ($supportedLabels -join ",")
            Legacy  = $legacyFound
            CertKey = $keyText
            Expires = $expires
            PQC     = $pqcStatus
        })
}

# ---------------------------------------------------------------------------
# Skriv CBOM
# ---------------------------------------------------------------------------

$bom = [ordered]@{
    bomFormat    = "CycloneDX"
    specVersion  = "1.6"
    serialNumber = ("urn:uuid:" + [guid]::NewGuid().ToString())
    version      = 1
    metadata     = [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        tools     = [ordered]@{
            components = @(
                [ordered]@{ type = "application"; name = "Scan-Cbom.ps1"; version = "0.1" }
            )
        }
    }
    components   = $script:Components.ToArray()
    dependencies = $dependencies.ToArray()
    compositions = @(
        [ordered]@{
            aggregate  = "incomplete"
            assemblies = $hostRefs.ToArray()
        }
    )
}

$json = ConvertTo-Json -InputObject $bom -Depth 30
[System.IO.File]::WriteAllText(
    [System.IO.Path]::Combine((Get-Location).Path, $OutFile),
    $json,
    (New-Object System.Text.UTF8Encoding($false))
)

Write-Host ""
$summary | Format-Table -AutoSize
Write-Host "CBOM skriven till $OutFile ($($script:Components.Count) komponenter)."
Write-Host "Tips: validera filen mot CycloneDX 1.6 JSON-schemat innan du lämnar den vidare."
