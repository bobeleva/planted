"""Programs that use no algorithm of the library, although each of them looks as if it did. A CBOM must name none."""

from __future__ import annotations

# name: (what it is, the program). A control returns None: there is nothing for the oracle to recognise.
CONTROLS: dict[str, tuple[str, str]] = {
    "comment": ("algorithms only in the docstring and in comments", '''\
"""Reads a message.

An earlier version called X25519PrivateKey.generate() and AESGCM(key).encrypt(nonce, message, None).
"""


def run(message: bytes) -> None:
    # digest = hashes.Hash(hashes.SHA256())
    # key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    print(len(message))
'''),
    "strings": ("algorithms only as text", '''\
"""Prints what a product claims to support."""

CLAIMS = ["cryptography.hazmat.primitives.ciphers.aead.AESGCM", "X25519PrivateKey", "SHA256", "ML-KEM-768"]


def run(message: bytes) -> None:
    print(", ".join(CLAIMS))
'''),
    "unused_import": ("imported and never used", '''\
"""Reads a message."""

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: F401
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401


def run(message: bytes) -> None:
    print(len(message))
'''),
    "own_class": ("a class of its own with the name of an algorithm", '''\
"""Labels a parcel."""


class AESGCM:
    """A label: Address, Entrance, Street, Gate, City, Municipality."""

    def __init__(self, text: str) -> None:
        self.text = text

    def encrypt(self) -> str:
        return self.text.title()


def run(message: bytes) -> None:
    print(AESGCM("planted").encrypt())
'''),
    "own_module": ("a module of its own named like one of the library", '''\
"""Counts potatoes. `hashes` is the module next to this file."""

import hashes


def run(message: bytes) -> None:
    print(hashes.SHA256().weight(len(message)))
'''),
    "annotation": ("a key class only in an annotation", '''\
"""Says how long a message is, with or without a key at hand."""

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def run(message: bytes, key: Ed25519PublicKey | None = None) -> None:
    print(len(message), key is None)
'''),
    "renamed": ("a class that gets another name and is never used", '''\
"""Reads a message."""

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

Algorithm = AESGCM


def run(message: bytes) -> None:
    print(len(message))
'''),
    "table": ("classes in a table from which none is taken", '''\
"""Prints what a program supports."""

from cryptography.hazmat.primitives.hashes import MD5, SHA1, SHA256

SUPPORTED = {"md5": MD5, "sha1": SHA1, "sha256": SHA256}


def run(message: bytes) -> None:
    print(", ".join(SUPPORTED))
'''),
    "type_check": ("a key class only in a check of a type", '''\
"""Says whether a message is a key."""

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def run(message: bytes) -> None:
    print(isinstance(message, Ed25519PrivateKey))
'''),
    "exception": ("only an exception of the library", '''\
"""Reads a message and is ready for a bad one."""

from cryptography.exceptions import InvalidSignature


def run(message: bytes) -> None:
    try:
        print(message.decode())
    except InvalidSignature:
        print("no")
'''),
    "comparison": ("only the comparison in constant time", '''\
"""Compares two messages."""

from cryptography.hazmat.primitives.constant_time import bytes_eq


def run(message: bytes) -> None:
    print(bytes_eq(message, bytes(message)))
'''),
    "block_padding": ("only the padding of a message to whole blocks", '''\
"""Pads a message to whole blocks."""

from cryptography.hazmat.primitives.padding import PKCS7


def run(message: bytes) -> None:
    padder = PKCS7(128).padder()
    print(len(padder.update(message) + padder.finalize()))
'''),
    "certificate_name": ("only a name of the X.509 module", '''\
"""Writes a name the way certificates do."""

from cryptography import x509
from cryptography.x509.oid import NameOID


def run(message: bytes) -> None:
    print(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "planted")]).rfc4514_string())
'''),
}
# the module that `own_module` imports
OWN_HASHES = '''\
"""Kinds of hash browns. Nothing here has to do with cryptography."""


class SHA256:
    """Shredded, Hot And buttered, 256 grams."""

    def weight(self, portions: int) -> int:
        return 256 * portions
'''
