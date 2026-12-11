# SPDX-License-Identifier: GPL-2.0-or-later
"""Loopback SFTP fixture and native integration checks. Requires Paramiko."""
import argparse
import hashlib
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
import threading
import time

import paramiko


CONTENT = b"Sally SFTP loopback test\n" * 20000
NAME = "Sally-\u6d4b\u8bd5.txt"
PASSWORD = "loopback-only-test"


def attributes(mode, size=0, name=None):
    item = paramiko.SFTPAttributes()
    item.st_mode = mode
    item.st_size = size
    item.st_mtime = item.st_atime = 1700000000
    item.filename = name
    return item


class Auth(paramiko.ServerInterface):
    def __init__(self, user_key):
        self.user_key = user_key

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_auth_password(self, username, password):
        return (paramiko.AUTH_SUCCESSFUL if (username, password) == ("sally", PASSWORD)
                else paramiko.AUTH_FAILED)

    def check_auth_publickey(self, username, key):
        return (paramiko.AUTH_SUCCESSFUL if username == "sally" and key == self.user_key
                else paramiko.AUTH_FAILED)

    def check_channel_request(self, kind, channel_id):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


class RemoteFile(paramiko.SFTPHandle):
    def __init__(self, slow):
        super().__init__()
        self.slow = slow

    def read(self, offset, length):
        if self.slow:
            time.sleep(0.5)
        return CONTENT[offset:offset + length]


class Files(paramiko.SFTPServerInterface):
    def canonicalize(self, path):
        return "/" if path == "." else super().canonicalize(path)

    def list_folder(self, path):
        if path == "/":
            return [attributes(stat.S_IFDIR | 0o755, name="bulk"),
                    attributes(stat.S_IFREG | 0o644, len(CONTENT), NAME),
                    attributes(stat.S_IFREG | 0o644, len(CONTENT), "slow.txt"),
                    attributes(stat.S_IFLNK | 0o777, name="link")]
        if path == "/bulk":
            return [attributes(stat.S_IFREG | 0o644, name=f"item-{n:05}.txt") for n in range(3000)]
        return paramiko.SFTP_NO_SUCH_FILE

    def lstat(self, path):
        if path in ("/" + NAME, "/slow.txt"):
            return attributes(stat.S_IFREG | 0o644, len(CONTENT))
        if path == "/link":
            return attributes(stat.S_IFLNK | 0o777)
        return paramiko.SFTP_NO_SUCH_FILE

    def open(self, path, flags, attr):
        if path in ("/" + NAME, "/slow.txt") and flags == 0:
            return RemoteFile(path == "/slow.txt")
        return paramiko.SFTP_PERMISSION_DENIED


class Server:
    def __init__(self):
        self.host_key = paramiko.ECDSAKey.generate()
        self.user_key = paramiko.RSAKey.generate(2048)
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.port = self.listener.getsockname()[1]

    def serve(self):
        while True:
            connection, _ = self.listener.accept()
            threading.Thread(target=self.connect, args=(connection,), daemon=True).start()

    def connect(self, connection):
        with connection:
            with paramiko.Transport(connection) as transport:
                transport.add_server_key(self.host_key)
                transport.set_subsystem_handler("sftp", paramiko.SFTPServer, Files)
                try:
                    transport.start_server(server=Auth(self.user_key))
                    while transport.is_active():
                        time.sleep(0.05)
                except (EOFError, OSError, paramiko.SSHException):
                    pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path)
    args = parser.parse_args()
    server = Server()
    fingerprint = hashlib.sha256(server.host_key.asbytes()).hexdigest().upper()
    if not args.driver:
        print(f"127.0.0.1:{server.port}  SHA-256 {fingerprint}", flush=True)
        server.serve()
    else:
        threading.Thread(target=server.serve, daemon=True).start()
        with tempfile.TemporaryDirectory(prefix="sally-sftp-") as temp:
            root = Path(temp)
            key = root / "unicode-\u5bc6\u94a5.pem"
            server.user_key.write_private_key_file(str(key))
            subprocess.run([str(args.driver.resolve()), str(server.port), str(root),
                            fingerprint, str(key)], check=True, timeout=60)
            assert (root / NAME).read_bytes() == CONTENT
            assert not (root / "cancelled.txt").exists()
            assert not list(root.glob(".sally-sftp-*"))
            print("Verified downloaded bytes and partial-file cleanup.")
