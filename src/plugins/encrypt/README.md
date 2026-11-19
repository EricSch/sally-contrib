# File Encryption

Ported from the replacement Encrypt plugin in the local Open Salamander tree to
Sally's SDK 109. It uses wide panel paths, item names, metadata and notifications.
The old secure-erase plugin is not used.

Encrypt selected files or folder trees with **Plugins > File Encryption**:

- 7z uses AES-256 and encrypts filenames; ZIP uses WinZip AES-256 with visible names.
- AES-256-GCM and ChaCha20-Poly1305 create authenticated `.salenc` files.
- Existing output is never overwritten. Originals are retained by default.
- Optional deletion runs after verification; it does not promise secure erasure.

## Build and runtime dependencies

`plugin_encrypt` is part of normal CMake builds and `populate`, which also adds it
to `plugins/plugins.ver`. The dialogs currently use English resources.

For x64, prepare runtime files before configuring CMake:

```powershell
./tools/install-encrypt-runtime.ps1 -Destination build/encrypt-runtime
# In an x64 Visual Studio Developer PowerShell, with Perl available:
./tools/build-encrypt-openssl.ps1 -Destination build/encrypt-runtime/openssl
cmake -S . -B build
cmake --build build --config Release --target populate
```

The first script verifies pinned SHA-256 hashes and installs 7-Zip into the
default engine directory, `build/encrypt-runtime/engine`. Alternatively set
`SALLY_ENCRYPT_ENGINE_DIR` to a directory containing `7z.exe`, `7z.dll` and
`License.txt`.

Set `SALLY_ENCRYPT_CRYPTO_DIR` to a directory containing `libcrypto-3-x64.dll`
and `OpenSSL-LICENSE.txt`. This defaults to `build/encrypt-runtime/openssl`.
`populate` installs the crypto DLL under `utils` and the archive engine under
`plugins/encrypt/engine`, together with their licenses. Missing runtimes produce
configure warnings; the corresponding operation reports an error at runtime.

For x86 or ARM64, supply runtimes built for that architecture. The two helper
scripts above prepare x64 runtimes only. The expected crypto DLL names are
`libcrypto-3.dll` for x86 and `libcrypto-3-arm64.dll` for ARM64.

## Tests

From an x64 Visual Studio Developer PowerShell:

```powershell
./tests/encrypt/build-driver.ps1
python -m pip install cryptography py7zr pyzipper
build/encrypt-runtime/tests/plugin-abi.exe build/out/sally/Release_x64/plugins/encrypt/encrypt.dll
python tests/encrypt/test_encryption.py build/encrypt-runtime/tests/driver.exe build/encrypt-runtime/openssl/libcrypto-3-x64.dll build/encrypt-runtime/engine/7z.exe build/encrypt-test-files
python tests/encrypt/test_folders.py build/encrypt-runtime/tests/driver.exe build/encrypt-runtime/openssl/libcrypto-3-x64.dll build/encrypt-runtime/engine/7z.exe build/encrypt-test-folders
```

Use the actual engine directory in the test commands. Each test requires a new
fixture directory and refuses to reuse one. Coverage includes independent
decryption, altered ciphertext, wrong passwords, Unicode/long paths, folder
round trips, cancellation, overwrite refusal and verified-deletion guards.
