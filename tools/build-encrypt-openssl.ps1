# SPDX-License-Identifier: GPL-2.0-or-later
# Run from an x64 Visual Studio Developer PowerShell with native Perl on PATH.
param(
    [Parameter(Mandatory)][string]$Destination,
    [string]$Perl = 'perl.exe'
)

$ErrorActionPreference = 'Stop'
$version = '3.5.9'
$checksum = '603F5602E2EEF00D77FBD429D34DCD5822BB301757A1BC9CDB24C670F1EB859A'
$root = Join-Path $PSScriptRoot '../build/openssl'
$root = (New-Item -ItemType Directory -Force -Path $root).FullName
$destinationPath = (New-Item -ItemType Directory -Force -Path $Destination).FullName
$archive = Join-Path $root "openssl-$version.tar.gz"
$source = Join-Path $root "openssl-$version"
$perlExe = (Get-Command $Perl -CommandType Application | Select-Object -First 1).Source
$env:PATH = (Split-Path -Parent $perlExe) + ';' + $env:PATH

if (!(Test-Path -LiteralPath $archive)) {
    $url = "https://github.com/openssl/openssl/releases/download/openssl-$version/openssl-$version.tar.gz"
    curl.exe --fail --location --silent --show-error $url --output $archive
    if ($LASTEXITCODE) { throw 'OpenSSL source download failed.' }
}
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $checksum) {
    throw "OpenSSL $version source checksum mismatch."
}
if (!(Test-Path -LiteralPath (Join-Path $source 'Configure'))) {
    tar.exe -xf $archive -C $root
    if ($LASTEXITCODE) { throw 'OpenSSL source extraction failed.' }
}

Push-Location $source
try {
    & $perlExe Configure VC-WIN64A shared no-asm no-tests no-docs no-legacy no-apps
    if ($LASTEXITCODE) { throw 'OpenSSL Configure failed.' }
    nmake.exe build_generated libcrypto-3-x64.dll libssl-3-x64.dll
    if ($LASTEXITCODE) { throw 'OpenSSL compilation failed.' }

    foreach ($name in 'libcrypto-3-x64.dll', 'libssl-3-x64.dll') {
        Copy-Item -LiteralPath (Join-Path $source $name) -Destination $destinationPath
    }
    Copy-Item -LiteralPath (Join-Path $source 'LICENSE.txt') -Destination (Join-Path $destinationPath 'OpenSSL-LICENSE.txt')
}
finally {
    Pop-Location
}
