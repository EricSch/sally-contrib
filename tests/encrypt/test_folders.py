# SPDX-License-Identifier: GPL-2.0-or-later
"""Recursive folder round trips and deletion guards, using disposable fixtures.
Usage: python test_folders.py DRIVER LIBCRYPTO SEVENZIP NEW_WORKDIR
"""
from pathlib import Path
import json
import os
import subprocess
import sys
import py7zr
import pyzipper

driver, dll, engine, directory = [str(Path(p).resolve()) for p in sys.argv[1:]]
root = Path(directory)
root.mkdir()
password = "correct horse battery staple 密碼🔐"


def run(command, source, destination, *names, success=True):
    exe = engine if command in ("7z", "zip", "extract", "extract-wrong") else dll
    result = subprocess.run([driver, command, exe, str(source), str(destination), *names], capture_output=True)
    assert (result.returncode == 0) == success, (command, result.stdout, result.stderr)


def inventory(base):
    return {p.relative_to(base).as_posix(): None if p.is_dir() else p.read_bytes() for p in base.rglob("*")}


source = root / "source"
source.mkdir()
folder = "folder-秘密-😀"
tree = source / folder
(tree / "empty").mkdir(parents=True)
(tree / "nested" / "deeper" / "empty-leaf").mkdir(parents=True)
(tree / "nested" / "deeper" / "text-界😀.txt").write_bytes(b"nested data\r\n")
(tree / "binary.bin").write_bytes(os.urandom(1024 * 1024 + 33))
(tree / "zero").write_bytes(b"")
long = tree
for i in range(3):
    long /= "long-" + str(i) + "-" + "界" * 65
long.mkdir(parents=True)
(long / "long-name-😀.txt").write_bytes(b"long path content")
assert len(str(long)) > 260
(source / "standalone.txt").write_bytes(b"mixed selection")
(source / "only-empty").mkdir()
expected = inventory(source)
names = [folder, "standalone.txt", "only-empty"]

for method in ("7z", "zip"):
    archive = root / f"folders.{method}"
    run(method, source, archive, *names)
    output = root / f"restored-{method}"
    run("extract", archive, output)
    assert inventory(output) == expected
    if method == "7z":
        independent = root / "independent-7z"
        with py7zr.SevenZipFile(archive, password=password) as reader:
            reader.extractall(independent)
        assert inventory(independent) == expected
    else:
        with pyzipper.AESZipFile(archive) as reader:
            reader.setpassword(b"correct horse battery staple ZIP")
            for name, data in expected.items():
                key = name + "/" if data is None else name
                assert key in reader.namelist()
                if data is not None:
                    assert reader.read(key) == data
    run(method, source, tree / f"inside.{method}", folder, success=False)
    assert not (tree / f"inside.{method}").exists()
print("7z/ZIP: nested files, CJK/emoji, mixed selections, empty directories, independent readers, inside-output rejection: PASS")

for method in ("aes", "chacha"):
    encrypted = root / f"encrypted-{method}"
    encrypted.mkdir()
    run(method + "-tree", source, encrypted, *names)
    encrypted_tree = inventory(encrypted)
    assert set(encrypted_tree) == {name if data is None else name + ".salenc" for name, data in expected.items()}
    restored = root / f"restored-{method}"
    restored.mkdir()
    run("decrypt-tree", encrypted, restored, folder, "standalone.txt.salenc", "only-empty")
    assert inventory(restored) == expected
    run(method + "-tree", source, tree, folder, success=False)
    run(method + "-tree", source, encrypted, *names, success=False)
    bad = root / f"wrong-{method}"
    bad.mkdir()
    run("decrypt-tree-wrong", encrypted, bad, folder, success=False)
    assert not [p for p in bad.rglob("*") if p.is_file()]
print("GCM/ChaCha: mirrored recursive encryption/decryption, empty directories, collision/inside-output checks, wrong password: PASS")

disposable = root / "delete-source"
(disposable / "selected" / "nested" / "empty").mkdir(parents=True)
(disposable / "selected" / "nested" / "file.txt").write_bytes(b"delete after verification")
encrypted = root / "delete-output"
encrypted.mkdir()
run("aes-tree-delete", disposable, encrypted, "selected")
assert not (disposable / "selected").exists()
preserve = root / "preserve-source"
(preserve / "selected").mkdir(parents=True)
(preserve / "selected" / "old.txt").write_bytes(b"old")
run("tree-delete-new-file", preserve, root, "selected", success=False)
assert (preserve / "selected" / "new-file.txt").read_bytes() == b"preserve new content"

outside = root / "outside"
outside.mkdir()
(outside / "do-not-touch.txt").write_bytes(b"outside data")
junction_source = root / "junction-source"
(junction_source / "selected").mkdir(parents=True)
result = subprocess.run(["cmd", "/c", "mklink", "/J", str(junction_source / "selected" / "link"), str(outside)], capture_output=True)
assert result.returncode == 0, result.stderr
for method in ("7z", "zip", "aes-tree", "chacha-tree"):
    run(method, junction_source, root / "rejected", "selected", success=False)
assert (outside / "do-not-touch.txt").read_bytes() == b"outside data"
alias = root / "inside-alias"
result = subprocess.run(["cmd", "/c", "mklink", "/J", str(alias), str(tree)], capture_output=True)
assert result.returncode == 0, result.stderr
run("7z", source, alias / "must-not-create.7z", folder, success=False)
run("aes-tree", source, alias, folder, success=False)
assert not (tree / "must-not-create.7z").exists()
assert not list(root.rglob(".salcrypt-*"))
(root / "results.json").write_text(json.dumps({"recursive_archives": True, "recursive_aead": True, "verified_tree_deletion": True, "new_files_preserved": True, "junctions_rejected": True}, indent=2))
print("Deletion: verified tree removed, new files preserved, junctions rejected, private snapshot cleanup: PASS")
