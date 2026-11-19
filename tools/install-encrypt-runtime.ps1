# SPDX-License-Identifier: GPL-2.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Destination)
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$cache = Join-Path $repo 'build/encrypt-runtime'
New-Item -ItemType Directory -Force $cache | Out-Null
$assets = @(
    @('7z2605-x64.exe', 'FD99E86F57D8F429EF5ED045BF98315AF962E2309B0F1BA87A147A44C71647D0'),
    @('7zr.exe', '9BF582B894DFA665F852D7E9112B02290A1C303C2D95A21FCDC41FFCB03143B7')
)
foreach ($asset in $assets) {
    $path = Join-Path $cache $asset[0]
    if (!(Test-Path -LiteralPath $path)) {
        & curl.exe -fL "https://github.com/ip7z/7zip/releases/download/26.05/$($asset[0])" -o $path
        if ($LASTEXITCODE -ne 0) { throw "Download failed: $($asset[0])" }
    }
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $asset[1]) { throw "SHA-256 mismatch: $path" }
}
$unpacked = Join-Path $cache '7zip'
& (Join-Path $cache '7zr.exe') x (Join-Path $cache '7z2605-x64.exe') "-o$unpacked" -y | Out-Null
if ($LASTEXITCODE -ne 0) { throw '7-Zip extraction failed' }
$engine = Join-Path $Destination 'engine'
New-Item -ItemType Directory -Force $engine | Out-Null
foreach ($name in @('7z.exe', '7z.dll', 'License.txt')) {
    $source = Join-Path $unpacked $name
    Copy-Item -LiteralPath $source -Destination (Join-Path $engine $name) -Force
    if ((Get-FileHash -LiteralPath $source).Hash -ne (Get-FileHash -LiteralPath (Join-Path $engine $name)).Hash) { throw "Copy verification failed: $name" }
}
Write-Output "Installed verified 7-Zip 26.05 x64 archive runtime in $engine"
