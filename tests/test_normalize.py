import pytest

from planted.normalize import FAMILIES, normalize


@pytest.mark.parametrize(
    "algorithm, parameter, expected",
    [
        ("RSA", "2048", ("RSA", "2048")),
        ("RSA-2048", None, ("RSA", "2048")),
        ("rsa4096", None, ("RSA", "4096")),
        ("RSA-OAEP", None, ("RSA", None)),
        ("sha256WithRSAEncryption", None, ("RSA", None)),
        ("EC", "P-256", ("EC", "P-256")),
        ("ECDSA", "secp256r1", ("EC", "P-256")),
        ("ECDSA", None, ("EC", None)),
        ("ECDSA", "256", ("EC", None)),
        ("prime256v1", None, ("EC", "P-256")),
        ("ECDH", "secp384r1", ("EC", "P-384")),
        ("SHA384withECDSA", None, ("EC", None)),
        ("id-ecPublicKey", "P-521", ("EC", "P-521")),
        ("Ed25519", None, ("Ed25519", None)),
        ("X25519", None, ("X25519", None)),
        ("X25519MLKEM768", None, ("X25519MLKEM768", None)),
        ("ffdhe2048", None, ("DH", "2048")),
        ("RSAPublicKey", "2048", ("RSA", "2048")),
        ("ECPublicKey", "secp256r1", ("EC", "P-256")),
        ("EC-secp256r1", "nist/P-256", ("EC", "P-256")),
        ("EC-secp384r1", None, ("EC", "P-384")),
        ("x25519", None, ("X25519", None)),
        ("SecP256r1MLKEM768", None, (None, None)),
        ("(none named)", "2048", (None, None)),
        ("x25519_mlkem768", None, ("X25519MLKEM768", None)),
        ("ML-KEM-768", None, ("ML-KEM", "768")),
        ("ML-KEM", "1024", ("ML-KEM", "1024")),
        ("Kyber768", None, ("ML-KEM", "768")),
        ("ML-DSA-65", None, ("ML-DSA", "65")),
        ("AES-256-GCM", None, ("AES", "256")),
        ("AES", "128", ("AES", "128")),
        ("SHA-256", None, ("SHA-2", "256")),
        ("SHA256", None, ("SHA-2", "256")),
        ("SHA2-384", None, ("SHA-2", "384")),
        ("SHA-2", "256", ("SHA-2", "256")),
        ("SHA3-256", None, ("SHA-3", "256")),
        ("SHA-1", None, ("SHA-1", None)),
        ("ChaCha20-Poly1305", None, (None, None)),
        ("", None, (None, None)),
    ],
)
def test_normalize(algorithm, parameter, expected):
    assert normalize(algorithm, parameter) == expected


def test_every_family_is_its_own_canonical_spelling():
    for family in FAMILIES:
        assert normalize(family)[0] == family
