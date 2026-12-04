#!/usr/bin/env python3
"""Bygger distributionen: CbomApp.ps1, CbomApp.cmd, zip och SHA256SUMS.txt i dist/.

Användning: python tools/build.py [--version 0.1.0]
Källor: src/*.ps1 och docs/index.html (samma sida som GitHub Pages visar).
"""
import argparse, base64, hashlib, pathlib, shutil, zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
BOM = b"\xef\xbb\xbf"

HEADER = r'''<#
.SYNOPSIS
  Allt-i-ett: startar CBOM-analys lokalt, med skannern och webbsidan inbyggda.

.DESCRIPTION
  Kör den här filen (eller dubbelklicka CbomApp.cmd). Webbläsaren öppnas på
  http://localhost:8787 där du skriver in en webbplats och klickar Skanna.
  Inga andra filer behövs. Servern lyssnar bara på localhost.
  PQC-testet är påslaget som standard och använder OpenSSL 3.5 eller senare
  (hittas automatiskt i PATH eller vanliga installationsmappar).
  Skanna endast system du äger eller har tillstånd att testa.

.EXAMPLE
  .\CbomApp.ps1
  .\CbomApp.ps1 -Port 9000 -OpenSslPath "C:\Program Files\OpenSSL\bin\openssl.exe"
#>
[CmdletBinding()]
param(
    [int]$Port = 8787,
    [string]$OpenSslPath = "openssl"
)

'''

EXTRACT = r'''
$work = Join-Path ([System.IO.Path]::GetTempPath()) "cbom-app"
New-Item -ItemType Directory -Force -Path $work | Out-Null
$ScanScript = Join-Path $work "Scan-Cbom.ps1"
$HtmlFile = Join-Path $work "cbom-analys.html"
[System.IO.File]::WriteAllBytes($ScanScript, [Convert]::FromBase64String($ScanB64))
[System.IO.File]::WriteAllBytes($HtmlFile, [Convert]::FromBase64String($HtmlB64))

'''

CMD_LINES = [
    "@echo off",
    "setlocal",
    "echo Startar CBOM-analys, vanta ...",
    'set "SELF=%~f0"',
    "powershell -NoProfile -ExecutionPolicy Bypass -Command \"$t=[IO.File]::ReadAllText($env:SELF); $i=$t.LastIndexOf('::PAYLOAD::'); $b=$t.Substring($i+11) -replace '[^A-Za-z0-9+/=]',''; $p=Join-Path $env:TEMP 'CbomApp.ps1'; [IO.File]::WriteAllBytes($p,[Convert]::FromBase64String($b)); & $p\"",
    "pause",
    "exit /b",
    "::PAYLOAD::",
]


def b64(path):
    return base64.b64encode(path.read_bytes()).decode("ascii")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default=(ROOT / "VERSION").read_text().strip())
    args = ap.parse_args()

    src, html, dist = ROOT / "src", ROOT / "docs" / "index.html", ROOT / "dist"
    shutil.rmtree(dist, ignore_errors=True)
    dist.mkdir()
    web = ROOT / "server" / "web"
    if web.is_dir():
        shutil.copy(html, web / "index.html")  # servern bäddar in webbsidan

    runner = (src / "Start-CbomApp.ps1").read_text(encoding="utf-8-sig").splitlines()
    start = next(i for i, l in enumerate(runner) if l.startswith("$origin = "))
    body = "\n".join(runner[start:]) + "\n"
    ps = (HEADER
          + '$ScanB64 = "%s"\n' % b64(src / "Scan-Cbom.ps1")
          + '$HtmlB64 = "%s"\n' % b64(html)
          + EXTRACT + body)
    ps_bytes = BOM + ps.encode("utf-8")
    (dist / "CbomApp.ps1").write_bytes(ps_bytes)

    cmd = "\r\n".join(CMD_LINES) + "\r\n" + base64.b64encode(ps_bytes).decode("ascii") + "\r\n"
    (dist / "CbomApp.cmd").write_bytes(cmd.encode("ascii"))

    name = "cbom-analys-%s" % args.version
    zpath = dist / (name + ".zip")
    files = {
        "CbomApp.cmd": dist / "CbomApp.cmd",
        "CbomApp.ps1": dist / "CbomApp.ps1",
        "Scan-Cbom.ps1": src / "Scan-Cbom.ps1",
        "Start-CbomApp.ps1": src / "Start-CbomApp.ps1",
        "cbom-analys.html": html,
        "README.md": ROOT / "README.md",
        "LICENSE": ROOT / "LICENSE",
    }
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        for arc, p in files.items():
            z.write(p, name + "/" + arc)

    digest = hashlib.sha256(zpath.read_bytes()).hexdigest()
    (dist / "SHA256SUMS.txt").write_text("%s  %s\n" % (digest, zpath.name))
    print("Byggde", zpath.name, digest)


if __name__ == "__main__":
    main()
