# SFTP Client

Open **SFTP** from either pane's drive menu, or enter
`sftp://username@host:port/path` in Change Directory. If no path is given,
the panel opens the remote home directory. Port 22 is the default.

Verify the displayed SHA-256 host key fingerprint independently before
trusting a server. Sally checks the fingerprint before sending credentials
and refuses changed keys. Trusted fingerprints are saved with the plugin
configuration. The plugin does not store credentials.

The first release supports password authentication and compatible RSA/ECDSA
private keys, folder navigation, refresh, and F5 downloads of regular files
to a Windows directory. Downloads refuse existing destinations. Cancel removes
the in-progress temporary file, and any files already completed remain.
Uploads, remote changes, recursive folder downloads, SSH agent authentication,
and Ed25519 keys are outside this version.

Build with Visual Studio CMake on Windows 10 or later:

```powershell
cmake -S . -B build -DSALLY_BUILD_SFTP=ON
cmake --build build --config Release --target populate
```

CMake downloads the SHA-256-pinned libssh2 release and links it statically
using Windows CNG. For offline builds, point
`FETCHCONTENT_SOURCE_DIR_SALLY_LIBSSH2` at the extracted pinned release.

The loopback integration test requires Python with Paramiko installed:

```powershell
cmake --build build --config Debug --target sftp_session_tests
python tests/sftp/loopback.py --driver build/src/plugins/sftp/Debug/sftp_session_tests.exe
```
