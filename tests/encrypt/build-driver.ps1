# SPDX-License-Identifier: GPL-2.0-or-later
# Run in an x64 Visual Studio Developer PowerShell.
$ErrorActionPreference='Stop'
$repo=Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$output=Join-Path $repo 'build/encrypt-runtime/tests'
New-Item -ItemType Directory -Force $output | Out-Null
Push-Location $repo
try {
    & cl.exe /nologo /EHsc /W4 /std:c++17 /utf-8 /D_WIN32_WINNT=0x0602 /MD tests/encrypt/driver.cpp src/plugins/encrypt/crypto.cpp src/plugins/encrypt/archive.cpp src/plugins/encrypt/tree.cpp "/Fo$output/" "/Fe$output/driver.exe" /link bcrypt.lib advapi32.lib
    if ($LASTEXITCODE -ne 0) { throw 'Encryption test driver build failed' }
    & cl.exe /nologo /EHsc /W4 /std:c++17 /utf-8 /MD tests/encrypt/plugin_abi.cpp "/Fo$output/" "/Fe$output/plugin-abi.exe"
    if ($LASTEXITCODE -ne 0) { throw 'Plugin ABI test build failed' }
} finally { Pop-Location }
