"""Change programs on purpose and check that the oracle notices every change.

    python mutants.py

Each mutant changes one program in a copy: another algorithm, another key size or curve, another number of iterations,
a control that starts to use an algorithm, a program that stops. The oracle must then disagree with the manifest about
that program. It must agree about the same programs unchanged.
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

from generate import APP, HERE, OUT
from oracle import check

# program, what to replace in it, with what, and what that means
MUTANTS = [
    ("x25519/name.py", {"X25519": "X448", "x25519": "x448"}, "X448 for X25519"),
    ("ecdh-p256/full.py", {"SECP256R1": "SECP384R1"}, "another curve in a key exchange"),
    ("mlkem768/alias.py", {"MLKEM768": "MLKEM1024"}, "ML-KEM-1024 for ML-KEM-768"),
    ("ed25519/module.py", {"Ed25519": "Ed448", "ed25519": "ed448"}, "Ed448 for Ed25519"),
    ("rsa-pss/name.py", {"padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.DIGEST_LENGTH)": "padding.PKCS1v15()"}, "another signature scheme"),
    ("rsa-oaep/assigned.py", {"key_size=3072": "key_size=2048"}, "a shorter RSA key"),
    ("mldsa65/module_alias.py", {"MLDSA65": "MLDSA44"}, "ML-DSA-44 for ML-DSA-65"),
    ("aes256-ctr/full.py", {"AES256": "AES128", "urandom(32)": "urandom(16)"}, "AES-128 for AES-256"),
    ("aesgcm/alias.py", {"bit_length=256": "bit_length=128"}, "a shorter key in AES-GCM"),
    ("sha256/assigned.py", {"SHA256": "SHA512"}, "SHA-512 for SHA-256"),
    ("hmac-sha256/name.py", {"SHA256": "SHA512"}, "another hash in HMAC"),
    ("argon2id/name.py", {"Argon2id": "Argon2i"}, "Argon2i for Argon2id"),
    ("pbkdf2/module.py", {"600_000": "600_001"}, "one iteration more in PBKDF2"),
    ("controls/comment.py", {
        "def run(message: bytes) -> None:": "from cryptography.hazmat.primitives import hashes\n\n\ndef run(message: bytes) -> dict:",
        "    print(len(message))": "    digest = hashes.Hash(hashes.SHA256())\n    digest.update(message)\n    return {'digest': digest.finalize()}",
    }, "a control that uses SHA-256"),
    ("controls/annotation.py", {
        "import Ed25519PublicKey": "import Ed25519PrivateKey, Ed25519PublicKey", "key is None)": "Ed25519PrivateKey.generate())",
    }, "a control that makes a key and does not return it"),
    ("controls/table.py", {'", ".join(SUPPORTED)': 'Hash(SUPPORTED["md5"]()).finalize()', "import MD5": "import Hash, MD5"}, "a control that takes a hash from its table"),
    ("fernet/full.py", {"    key = ": "    return None\n    key = "}, "a program that stops before it does anything"),
]


def main() -> int:
    cases = {case["file"]: case for case in json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))["cases"]}
    chosen = [cases[(APP / name).relative_to(HERE).as_posix()] for name, _, _ in MUTANTS]
    _, problems = check(chosen, HERE)
    if problems:
        raise SystemExit("the oracle does not agree about the unchanged programs:\n" + "\n".join(problems))
    base = OUT / "mutants"
    shutil.rmtree(base, ignore_errors=True)
    for case, (name, changes, _) in zip(chosen, MUTANTS):
        text = (HERE / case["file"]).read_text(encoding="utf-8")
        for old, new in changes.items():
            if old not in text:
                raise SystemExit(f"{name} has no {old!r}")
            text = text.replace(old, new)
        path = base / case["file"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    found, _ = check(chosen, base)
    missed = 0
    for case, names, (name, _, what) in zip(chosen, found, MUTANTS):
        noticed = names != ([case["expect"]["algorithm"]] if case["expect"]["algorithm"] else [])
        missed += not noticed
        print(f"{'noticed' if noticed else 'MISSED'}: {name}, {what}: found {', '.join(names) or 'nothing'}")
    print(f"{len(MUTANTS)} mutants, {missed} missed")
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
