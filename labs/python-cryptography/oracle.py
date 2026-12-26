"""Run every program of the lab and say which algorithm it used, from what it returns.

    python oracle.py              # checks out/app against manifest.json
    python oracle.py --record     # also writes what the oracle found into manifest.json

A program returns its keys and its result. Other implementations then try the algorithms of CHECKS that give a result of
this kind: they verify the signature, open the sealed message, or compute the secret, the digest, the tag or the derived
key again. The algorithm that succeeds is the one that made the result, and it must be the only one. The oracle does not
read the source of a program and is not told what to expect. It uses the library cryptography only to write down the
private keys that the programs return.

A control returns nothing, so for a control Python's own profiler says which parts of the library it calls.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import io
import json
import runpy
import sys
import warnings
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from importlib.metadata import version
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from Crypto.Cipher import AES, DES3, PKCS1_OAEP, ChaCha20, ChaCha20_Poly1305
from Crypto.Hash import BLAKE2b, CMAC, HMAC, MD5, SHA1, SHA3_256, SHA256, SHA384, SHA512
from Crypto.Protocol.DH import key_agreement
from Crypto.Protocol.KDF import HKDF, PBKDF2, scrypt
from Crypto.PublicKey import DSA, ECC, RSA
from Crypto.Signature import DSS, eddsa, pkcs1_15, pss
from cryptography.hazmat.primitives import serialization
from cryptography.utils import CryptographyDeprecationWarning
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65
from kyber_py.ml_kem import ML_KEM_768, ML_KEM_1024

HERE = Path(__file__).resolve().parent
MESSAGE = b"planted: a message for every program"
# RFC 7919, appendix A.1: 2^2048 - 2^1984 + {[2^1918 * e] + 560316 } * 2^64 - 1
E_1918 = 0xADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F619172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA886B423861285C97


def der(key) -> bytes:
    """A private key of the program in the form that other libraries read."""
    return key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def raw(value: bytes) -> bytes:
    """A key derivation function that changes nothing: the shared secret as it is."""
    return value


# --- an algorithm is recognised when its check returns True; a check that raises does not recognise its own work


def agrees(curve: str) -> Callable[[dict], bool]:
    def check(r: dict) -> bool:
        ours, theirs = (ECC.import_key(der(r[k])) for k in ("ours", "theirs"))
        return ours.curve == theirs.curve == curve and key_agreement(static_priv=ours, static_pub=theirs.public_key(), kdf=raw) == r["secret"]
    return check


def agrees_ffdhe2048(r: dict) -> bool:
    ours, theirs = (r[k].private_numbers() for k in ("ours", "theirs"))
    p = 2**2048 - 2**1984 + (2**64 * E_1918 & (2**1984 - 1)) + 2**64 - 1
    group = theirs.public_numbers.parameter_numbers
    return (group.p, group.g) == (p, 2) and pow(theirs.public_numbers.y, ours.x, p).to_bytes(256, "big") == r["secret"]


def decapsulates(scheme) -> Callable[[dict], bool]:
    return lambda r: scheme.decaps(scheme.key_derive(r["key"].private_bytes_raw())[1], r["sealed"]) == r["secret"]


def opens_oaep(r: dict) -> bool:
    key = RSA.import_key(der(r["key"]))
    return key.size_in_bits() == 3072 and PKCS1_OAEP.new(key, SHA256).decrypt(r["sealed"]) == MESSAGE


def verifies_eddsa(curve: str) -> Callable[[dict], bool]:
    def check(r: dict) -> bool:
        key = ECC.import_key(der(r["key"]))
        eddsa.new(key.public_key(), "rfc8032").verify(MESSAGE, r["signature"])
        return key.curve == curve
    return check


def verifies_mldsa(scheme) -> Callable[[dict], bool]:
    return lambda r: scheme.verify(scheme.key_derive(r["key"].private_bytes_raw())[0], MESSAGE, r["signature"])


def verifies_ecdsa(r: dict) -> bool:
    key = ECC.import_key(der(r["key"]))
    DSS.new(key, "fips-186-3", encoding="der").verify(SHA384.new(MESSAGE), r["signature"])
    return key.curve == "NIST P-384"


def verifies_rsa(scheme) -> Callable[[dict], bool]:
    def check(r: dict) -> bool:
        key = RSA.import_key(der(r["key"]))
        scheme.new(key).verify(SHA256.new(MESSAGE), r["signature"])
        return key.size_in_bits() == 3072
    return check


def verifies_dsa(r: dict) -> bool:
    key = DSA.import_key(der(r["key"]))
    DSS.new(key, "fips-186-3", encoding="der").verify(SHA256.new(MESSAGE), r["signature"])
    return key.p.bit_length() == 2048


def decrypts(mode: int, bits: int, **options) -> Callable[[dict], bool]:
    """AES without a tag."""
    def check(r: dict) -> bool:
        given = {"nonce": b"", "initial_value": r["nonce"]} if mode == AES.MODE_CTR else {"iv": r["nonce"]}
        opened = AES.new(r["key"], mode, **given, **options).decrypt(r["sealed"])
        return len(r["key"]) * 8 == bits and opened.startswith(MESSAGE) and not opened[len(MESSAGE):].strip(b"\0")
    return check


def opens_aes(mode: int, bits: int) -> Callable[[dict], bool]:
    """AES with a tag of 16 bytes at the end."""
    return lambda r: len(r["key"]) * 8 == bits and AES.new(r["key"], mode, nonce=r["nonce"]).decrypt_and_verify(r["sealed"][:-16], r["sealed"][-16:]) == MESSAGE


def decrypts_3des(r: dict) -> bool:
    return DES3.new(r["key"], DES3.MODE_CBC, r["nonce"]).decrypt(r["sealed"]).rstrip(b"\0") == MESSAGE


def decrypts_chacha20(r: dict) -> bool:
    # RFC 8439 with the block counter in front: 4 bytes, little-endian, then the nonce of 12 bytes
    cipher = ChaCha20.new(key=r["key"], nonce=r["nonce"][4:])
    cipher.seek(64 * int.from_bytes(r["nonce"][:4], "little"))
    return cipher.decrypt(r["sealed"]) == MESSAGE


def opens_chacha20_poly1305(r: dict) -> bool:
    cipher = ChaCha20_Poly1305.new(key=r["key"], nonce=r["nonce"])
    return cipher.decrypt_and_verify(r["sealed"][:-16], r["sealed"][-16:]) == MESSAGE


def hashes_with(module, **options) -> Callable[[dict], bool]:
    return lambda r: module.new(data=MESSAGE, **options).digest() == r["digest"]


def is_poly1305(r: dict) -> bool:
    # RFC 8439, section 2.5
    p, clamp = 2**130 - 5, 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    factor, addend = int.from_bytes(r["key"][:16], "little") & clamp, int.from_bytes(r["key"][16:], "little")
    total = 0
    for i in range(0, len(MESSAGE), 16):
        total = (total + int.from_bytes(MESSAGE[i:i + 16] + b"\1", "little")) * factor % p
    return ((total + addend) % 2**128).to_bytes(16, "little") == r["tag"]


def opens_fernet(r: dict) -> bool:
    # https://github.com/fernet/spec: version, time, IV, AES-128-CBC with PKCS #7, HMAC-SHA-256
    key, token = base64.urlsafe_b64decode(r["key"]), base64.urlsafe_b64decode(r["sealed"])
    HMAC.new(key[:16], token[:-32], SHA256).verify(token[-32:])
    opened = AES.new(key[16:], AES.MODE_CBC, token[9:25]).decrypt(token[25:-32])
    return token[0] == 0x80 and opened[:-opened[-1]] == MESSAGE


# what a program returns -> the algorithms that return this, with the check for each
CHECKS: dict[tuple[str, ...], dict[str, Callable[[dict], bool]]] = {
    ("ours", "secret", "theirs"): {
        "X25519": agrees("Curve25519"), "X448": agrees("Curve448"), "ECDH P-256": agrees("NIST P-256"), "DH 2048": agrees_ffdhe2048,
    },
    ("key", "sealed", "secret"): {"ML-KEM-768": decapsulates(ML_KEM_768), "ML-KEM-1024": decapsulates(ML_KEM_1024)},
    ("key", "sealed"): {"RSA-OAEP 3072": opens_oaep, "Fernet": opens_fernet},
    ("key", "signature"): {
        "Ed25519": verifies_eddsa("Ed25519"), "Ed448": verifies_eddsa("Ed448"), "ECDSA P-384": verifies_ecdsa, "DSA 2048": verifies_dsa,
        "RSA-PSS 3072": verifies_rsa(pss), "RSA PKCS #1 v1.5 3072": verifies_rsa(pkcs1_15),
        "ML-DSA-65": verifies_mldsa(ML_DSA_65), "ML-DSA-44": verifies_mldsa(ML_DSA_44),
    },
    ("key", "nonce", "sealed"): {
        "AES-256-CTR": decrypts(AES.MODE_CTR, 256), "AES-256-CBC": decrypts(AES.MODE_CBC, 256),
        "AES-256-CFB": decrypts(AES.MODE_CFB, 256, segment_size=128), "AES-128-CTR": decrypts(AES.MODE_CTR, 128),
        "AES-256-GCM": opens_aes(AES.MODE_GCM, 256), "AES-128-GCM": opens_aes(AES.MODE_GCM, 128), "AES-256-CCM": opens_aes(AES.MODE_CCM, 256),
        "AES-256-OCB": opens_aes(AES.MODE_OCB, 256), "Triple DES": decrypts_3des, "ChaCha20": decrypts_chacha20,
        "ChaCha20-Poly1305": opens_chacha20_poly1305,
    },
    ("digest",): {
        "SHA-256": hashes_with(SHA256), "SHA-512": hashes_with(SHA512), "SHA3-256": hashes_with(SHA3_256), "SHA-1": hashes_with(SHA1),
        "BLAKE2b": hashes_with(BLAKE2b, digest_bytes=64), "MD5": hashes_with(MD5),
    },
    ("key", "tag"): {
        "HMAC-SHA-256": lambda r: HMAC.new(r["key"], MESSAGE, SHA256).digest() == r["tag"],
        "HMAC-SHA-512": lambda r: HMAC.new(r["key"], MESSAGE, SHA512).digest() == r["tag"],
        "AES-256-CMAC": lambda r: len(r["key"]) == 32 and CMAC.new(r["key"], MESSAGE, AES).digest() == r["tag"],
        "Poly1305": is_poly1305,
    },
    ("derived", "salt"): {
        "HKDF-SHA-256": lambda r: HKDF(MESSAGE, 32, r["salt"], SHA256) == r["derived"],
        "PBKDF2-HMAC-SHA-256": lambda r: PBKDF2(MESSAGE, r["salt"], 32, 600_000, hmac_hash_module=SHA256) == r["derived"],
        "scrypt": lambda r: scrypt(MESSAGE, r["salt"], 32, 2**14, 8, 1) == r["derived"],
        "Argon2id": lambda r: hash_secret_raw(MESSAGE, r["salt"], 3, 65536, 4, 32, Type.ID) == r["derived"],
        "Argon2i": lambda r: hash_secret_raw(MESSAGE, r["salt"], 3, 65536, 4, 32, Type.I) == r["derived"],
    },
}


# the library's modules with algorithms, in Python and compiled, and two that have none
ALGORITHMS = ("cryptography.fernet", "cryptography.hazmat.primitives.", "cryptography.hazmat.decrepit.", "cryptography.hazmat.bindings._rust.openssl")
HARMLESS = ("cryptography.hazmat.primitives.constant_time", "cryptography.hazmat.primitives.padding")


def followed(function: Callable, message: bytes) -> tuple[dict | None, list[str]]:
    """What a program returns, and the modules with algorithms that it called on the way."""
    called = set()

    def note(frame, event: str, thing) -> None:
        if event == "call":
            called.add(frame.f_globals.get("__name__") or "")
        elif event == "c_call":  # a method of a compiled class, or of an object of one
            owner = getattr(thing, "__self__", None)
            called.add((owner if isinstance(owner, type) else type(owner)).__module__)

    sys.setprofile(note)
    try:
        result = function(message)
    finally:
        sys.setprofile(None)
    return result, sorted(name for name in called if name.startswith(ALGORITHMS) and name not in HARMLESS)


def recognised(path: Path) -> list[str]:
    """The algorithms that explain what a program returns. For a control: the modules with algorithms that it called."""
    warnings.simplefilter("ignore", CryptographyDeprecationWarning)  # DSA and finite-field DH
    sys.path.insert(0, str(path.parent))  # as `python <path>` does
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            result, called = followed(runpy.run_path(str(path), run_name="lab")["run"], MESSAGE)
    finally:
        sys.path.remove(str(path.parent))
    if result is None:
        return called
    found = []
    for name, check in CHECKS[tuple(sorted(result))].items():
        try:
            if check(result):
                found.append(name)
        except Exception:  # noqa: BLE001  another algorithm's key, signature or message: every library has its own error
            continue
    return found


def check(cases: list[dict], base: Path) -> tuple[list[list[str]], list[str]]:
    """What the oracle found for each case, and a line for every disagreement with the manifest."""
    with ProcessPoolExecutor() as pool:
        found = list(pool.map(recognised, [base / case["file"] for case in cases]))
    expected = [[case["expect"]["algorithm"]] if case["expect"]["algorithm"] else [] for case in cases]
    problems = [f"{case['file']}: found {names or 'nothing'}, expected {want or 'nothing'}" for case, names, want in zip(cases, found, expected) if names != want]
    return found, problems


def versions() -> list[dict]:
    return [{"name": name, "version": version(name)} for name in ("pycryptodome", "kyber-py", "dilithium-py", "argon2-cffi")]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--record", action="store_true", help="write what the oracle found into manifest.json")
    args = parser.parse_args()
    path = HERE / "manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    found, problems = check(manifest["cases"], HERE)
    print("\n".join(problems + [f"{len(manifest['cases'])} programs run, {len(problems)} disagreement(s) with the manifest"]))
    if args.record and not problems:
        manifest["oracles"] = versions()
        for case, names in zip(manifest["cases"], found):
            case["oracle"] = {"oracle.py": names}
        path.write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
