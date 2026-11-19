# SPDX-License-Identifier: GPL-2.0-or-later
"""Run against the actual plugin engine; cryptography supplies independent AEAD decoding.

Usage: python tests/encrypt/test_encryption.py DRIVER LIBCRYPTO SEVENZIP WORKDIR
Install cryptography, py7zr and pyzipper in the test environment.
WORKDIR must be a new disposable directory.
"""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
import py7zr
import pyzipper

driver, dll, sevenzip, work = map(lambda s: str(Path(s).resolve()), sys.argv[1:])
root = Path(work)
root.mkdir()  # refuse to reuse or remove an existing directory
password = "correct horse battery staple 密碼🔐".encode()


def run(command, source, destination, *names, success=True):
    runtime = sevenzip if command in ("7z", "zip") or command.startswith("extract") else dll
    p = subprocess.run([driver, command, runtime, str(source), str(destination), *names], capture_output=True)
    assert (p.returncode == 0) == success, (command, p.returncode, p.stdout, p.stderr)


def decode(data):
    header = data[:64]
    assert header[:8] == b"SALENC\r\n" and header[8] == 1 and header[10] == 1
    size = struct.unpack_from("<Q", header, 36)[0]
    key = hashlib.scrypt(password, salt=header[16:32], n=131072, r=8, p=1, maxmem=160 * 1024**2, dklen=32)
    cipher = AESGCM(key) if header[9] == 1 else ChaCha20Poly1305(key)
    result = bytearray()
    offset = 64
    index = 0
    while True:
        n = struct.unpack_from("<I", data, offset)[0]
        aad = header + struct.pack("<QI", index, n)
        nonce = header[32:36] + struct.pack("<Q", index)
        chunk = data[offset + 4:offset + 4 + n + 16]
        result += cipher.decrypt(nonce, chunk, aad)
        offset += 20 + n
        index += 1
        if n == 0:
            break
    assert offset == len(data) and len(result) == size
    return bytes(result)


deep = root
for i in range(5):
    deep /= f"長いフォルダー😀-{i}-" + "a" * 35
deep.mkdir(parents=True)
assert len(str(deep)) > 260
payloads = [b"", b"a", os.urandom(1024**2), os.urandom(2 * 1024**2 + 37)]
for method in ("aes", "chacha"):
    for index, payload in enumerate(payloads):
        source = deep / f"秘密🔐-{method}-{index}.bin"
        source.write_bytes(payload)
        encrypted = source.with_suffix(".bin.salenc")
        restored = source.with_suffix(".restored")
        run(method, source, encrypted)
        assert source.read_bytes() == payload
        assert decode(encrypted.read_bytes()) == payload
        run("verify-original", encrypted, source)
        run("decrypt", encrypted, restored)
        assert restored.read_bytes() == payload
        blocked = source.with_suffix(".blocked")
        run("decrypt-wrong", encrypted, blocked, success=False)
        assert not blocked.exists()
        run("decrypt", encrypted, restored, success=False)  # never overwrite
        assert restored.read_bytes() == payload
    # Mutation coverage: header, length, ciphertext, tag, ordering, end marker, trailing data.
    good = encrypted.read_bytes()
    cases = []
    for at in (8, 9, 10, 16, 32, 36, 63, 64, 68, len(good) - 1):
        damaged = bytearray(good)
        damaged[at] ^= 1
        cases.append(damaged)
    cases.extend((good[:-1], good[:-20], good + b"x"))
    first_end = 64 + 20 + 1024**2
    second_end = first_end + 20 + 1024**2
    cases.append(good[:64] + good[first_end:second_end] + good[64:first_end] + good[second_end:])
    for i, data in enumerate(cases):
        bad = deep / f"damaged-{method}-{i}.salenc"
        bad.write_bytes(data)
        blocked = deep / f"blocked-{method}-{i}"
        run("decrypt", bad, blocked, success=False)
        assert not blocked.exists()
    cancelled = deep / f"cancelled-{method}.salenc"
    run("aes-cancel", source, cancelled, success=False)
    assert not cancelled.exists()
    blocked = deep / f"decrypt-cancelled-{method}"
    run("decrypt-cancel", encrypted, blocked, success=False)
    assert not blocked.exists()
    another = deep / f"another-{method}.salenc"
    run(method, source, another)
    assert another.read_bytes() != good  # fresh salt and nonce prefix
    # Produce ciphertext independently and require the native decoder to read it.
    external = deep / f"python-{method}.salenc"
    header = bytearray(64)
    header[:8] = b"SALENC\r\n"
    header[8:11] = bytes((1, 1 if method == "aes" else 2, 1))
    header[16:36] = os.urandom(20)
    text = b"Independent encoder, including a terminal authentication record."
    struct.pack_into("<Q", header, 36, len(text))
    key = hashlib.scrypt(password, salt=header[16:32], n=131072, r=8, p=1, maxmem=160 * 1024**2, dklen=32)
    cipher = AESGCM(key) if method == "aes" else ChaCha20Poly1305(key)
    data = bytes(header)
    for index, chunk in enumerate((text, b"")):
        encoded = struct.pack("<I", len(chunk))
        data += encoded + cipher.encrypt(header[32:36] + struct.pack("<Q", index), chunk, bytes(header) + struct.pack("<Q", index) + encoded)
    external.write_bytes(data)
    decoded = external.with_suffix(".decoded")
    run("decrypt", external, decoded)
    assert decoded.read_bytes() == text
print("AEAD: both algorithms, independent decoder, boundaries, long Unicode paths, tampering, wrong password, cancellation, no overwrite: PASS")

archive_source = root / "archive-source"
archive_source.mkdir()
names = ["秘密🔐.bin", "empty.txt", "-leading-switch.txt", "@list-name.txt", "[wildcard].txt"]
for i, name in enumerate(names):
    (archive_source / name).write_bytes(payloads[i % len(payloads)])
for method in ("7z", "zip"):
    archive = deep / f"標準-{method}.{method}"
    run(method, archive_source, archive, *names)
    extracted = deep / f"extracted-{method}"
    run("extract", archive, extracted)
    for name in names:
        assert (extracted / name).read_bytes() == (archive_source / name).read_bytes()
    blocked = deep / f"wrong-archive-{method}"
    run("extract-wrong", archive, blocked, success=False)
    assert not blocked.exists()
    run(method, archive_source, archive, *names, success=False)
    # An independent client (7z CLI, outside the adapter) must decrypt and report AES-256.
    archive_password = b"correct horse battery staple ZIP" if method == "zip" else password
    result = subprocess.run([sevenzip, "l", "-slt", "-sccUTF-8", str(archive)], input=archive_password + b"\n", capture_output=True)
    assert result.returncode == 0, result.stderr
    assert any(marker in result.stdout for marker in (b"AES-256", b"AES256", b"7zAES"))
    # Read archives with separate implementations, not just the bundled engine.
    if method == "zip":
        with pyzipper.AESZipFile(archive) as reader:
            reader.setpassword(archive_password)
            for name in names:
                assert reader.read(name) == (archive_source / name).read_bytes()
    else:
        independent = root / "py7zr-output"
        with py7zr.SevenZipFile(archive, mode="r", password=archive_password.decode()) as reader:
            reader.extractall(independent)
        for name in names:
            assert (independent / name).read_bytes() == (archive_source / name).read_bytes()
print("Archives: 7z encrypted headers, Unicode password, ZIP AES-256, batch content verification, independent py7zr/pyzipper readers, no overwrite: PASS")

unchanged = root / "delete-me.bin"
unchanged.write_bytes(b"disposable fixture")
run("delete", unchanged, root / "unused")
assert not unchanged.exists()
changed = root / "preserve-me.bin"
changed.write_bytes(b"changed fixture")
run("delete-changed", changed, root / "unused", success=False)
assert changed.exists()
linked = root / "hard-linked.bin"
linked.write_bytes(b"hard link fixture")
os.link(linked, root / "other-link.bin")
run("delete", linked, root / "unused", success=False)
assert linked.exists()
streams = root / "streams.bin"
streams.write_bytes(b"stream fixture")
Path(str(streams) + ":extra").write_bytes(b"must not lose this stream")
run("delete", streams, root / "unused", success=False)
assert streams.exists()
assert not list(root.rglob(".salcrypt-*")), "Temporary files were left behind"
print("Verified deletion: unchanged fixture deleted, changed fixture preserved, temporary cleanup: PASS")
