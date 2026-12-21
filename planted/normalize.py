"""Bring the many spellings of an algorithm to one family and one parameter.

Tools write "RSA-2048", "rsa" with a size of 2048, "sha256WithRSAEncryption";
"prime256v1", "secp256r1", "P-256". The truth in a case uses one spelling.
This module maps the rest onto it. It is deliberately small: a spelling it
does not know comes back as (None, None) and is counted as unrecognised,
not guessed.
"""

from __future__ import annotations

import re

FAMILIES = (
    "RSA", "EC", "Ed25519", "X25519", "DH", "DSA",
    "ML-KEM", "ML-DSA", "X25519MLKEM768",
    "AES", "SHA-1", "SHA-2", "SHA-3",
)

#: what an adapter writes where a tool listed something and named no algorithm
NO_ALGORITHM = "(none named)"

_CURVES = {
    "P-256": ("P256", "SECP256R1", "PRIME256V1"),
    "P-384": ("P384", "SECP384R1"),
    "P-521": ("P521", "SECP521R1"),
}
_EC_NAMES = ("EC", "ECC", "ECKEY", "ECPUBLICKEY", "IDECPUBLICKEY")
_RSA_SIZES = re.compile(r"(?<!\d)(1024|2048|3072|4096|7680|8192|15360)(?!\d)")


def _squash(text: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", text.upper())


def _curve(text: str) -> str | None:
    """The curve a text names, by a whole word: P-256, secp256r1, prime256v1, or the same after EC, ECDSA,
    ECDH or NIST. brainpoolP256r1 and secp256k1 are other curves, and name none of these."""
    words = [_squash(w) for w in re.split(r"[^A-Za-z0-9-]+", text.replace("-", "")) if w]
    for canonical, spellings in _CURVES.items():
        pattern = re.compile(r"(?:EC|ECDSA|ECDH|NIST)?(?:%s)" % "|".join(spellings))
        if any(pattern.fullmatch(w) for w in words):
            return canonical
    return None


def _pick(pattern: str, text: str) -> str | None:
    match = re.search(pattern, text)
    return match.group(1) if match else None


def normalize(algorithm: str, parameter: str | None = None) -> tuple[str | None, str | None]:
    """Return (family, parameter) in canonical form, or (None, None)."""
    if algorithm == NO_ALGORITHM:
        return None, None
    raw = f"{algorithm} {parameter or ''}"
    name = _squash(algorithm)
    everything = _squash(raw)

    if "X25519MLKEM768" in everything or ("X25519" in name and "KYBER768" in name):
        return "X25519MLKEM768", None
    if name.startswith(("MLKEM", "KYBER")):
        return "ML-KEM", _pick(r"(512|768|1024)", everything[5:])
    if name.startswith(("MLDSA", "DILITHIUM")):
        return "ML-DSA", _pick(r"(44|65|87)", everything[5:])
    if "ED25519" in name:
        return "Ed25519", None
    if "X25519" in name:
        return "X25519", None

    curve = _curve(raw)
    bare_curve = curve is not None and re.fullmatch(r"(?:EC|ECDSA|ECDH|NIST)?(?:%s)" % "|".join(_CURVES[curve]), name)
    if "ECDSA" in name or "ECDH" in name or name in _EC_NAMES or bare_curve:
        return "EC", curve
    if "RSA" in name:
        return "RSA", _pick(_RSA_SIZES.pattern, raw)
    if name == "DSA":
        return "DSA", _pick(_RSA_SIZES.pattern, raw)
    if name in ("DH", "DHE", "FFDH", "FFDHE", "DIFFIEHELLMAN") or re.fullmatch(r"FFDHE\d+", name):
        return "DH", _pick(_RSA_SIZES.pattern, raw)
    if name.startswith("AES"):
        return "AES", _pick(r"(128|192|256)", raw)
    if name.startswith("SHA3"):
        return "SHA-3", _pick(r"SHA-?3[-_/ ]?(224|256|384|512)", raw.upper())
    if name == "SHA1":
        return "SHA-1", None
    if name.startswith("SHA"):
        return "SHA-2", _pick(r"SHA-?2?[-_/ ]?(224|256|384|512)", raw.upper())
    return None, None
