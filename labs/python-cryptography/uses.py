"""What the programs do: one entry per algorithm, with the lines that use it.

`{Name}` in the lines is a name of `module`. The generator writes it in every way of importing it, see WAYS in
generate.py. The other imports, such as `hashes` in a signature, are the same in every program.

`named` and `also` say how a CBOM is read. Both are regular expressions for a whole name in lower case without
punctuation, so `AES-256-CTR` is read as `aes256ctr`. A name that matches `named` names the algorithm, with or without its
key size or curve. A name that matches `also` is true but names less or something else, such as `EdDSA` for Ed25519 or
the hash inside a signature. Any other name is wrong.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from textwrap import dedent

LIBRARY = "cryptography.hazmat.primitives"
HASHES = f"from {LIBRARY} import hashes"
PADDING = f"from {LIBRARY}.asymmetric import padding"
CIPHER = f"from {LIBRARY}.ciphers import Cipher"
CIPHER_AND_MODES = f"from {LIBRARY}.ciphers import Cipher, modes"
HMAC = "sha256|hmac((with)?sha256)?"

# RFC 7919, appendix A.1
FFDHE2048 = (
    "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8"
    "F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935984F0C70E0E68B77E2A689DAF3EFE872"
    "1DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB19"
    "0B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F619172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005"
    "C58EF1837D1683B2C6F34A26C1B2EFFA886B423861285C97FFFFFFFFFFFFFFFF"
)


@dataclass(frozen=True)
class Use:
    group: str
    algorithm: str  # as the oracle calls it
    module: str
    names: dict[str, str]  # a name of the module: what the program calls it when it gives it another name. The algorithm first.
    lines: str
    named: str
    also: str = ""
    imports: tuple[str, ...] = field(default=())
    constants: tuple[str, ...] = field(default=())

    @property
    def does(self) -> str:
        return {
            "key exchange": "Agrees on a secret with a peer.", "signature": "Signs a message.", "encryption": "Encrypts a message.",
            "hash": "Hashes a message.", "authentication": "Authenticates a message.", "key derivation": "Derives a key.",
        }[self.group]


def plain(name: str) -> str:
    """The name of an algorithm in lower case, without punctuation."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


USES: dict[str, Use] = {
    # ---------------------------------------------------------------- key exchange
    "x25519": Use(
        "key exchange", "X25519", f"{LIBRARY}.asymmetric.x25519", {"X25519PrivateKey": "PrivateKey"}, """
            ours, theirs = {X25519PrivateKey}.generate(), {X25519PrivateKey}.generate()
            secret = ours.exchange(theirs.public_key())
            return {"ours": ours, "theirs": theirs, "secret": secret}
        """, named="(id)?x25519", also="curve25519"),
    "x448": Use(
        "key exchange", "X448", f"{LIBRARY}.asymmetric.x448", {"X448PrivateKey": "PrivateKey"}, """
            ours, theirs = {X448PrivateKey}.generate(), {X448PrivateKey}.generate()
            secret = ours.exchange(theirs.public_key())
            return {"ours": ours, "theirs": theirs, "secret": secret}
        """, named="(id)?x448", also="curve448"),
    "ecdh-p256": Use(
        "key exchange", "ECDH P-256", f"{LIBRARY}.asymmetric.ec",
        {"ECDH": "Agreement", "SECP256R1": "Curve", "generate_private_key": "new_key"}, """
            ours, theirs = {generate_private_key}({SECP256R1}()), {generate_private_key}({SECP256R1}())
            secret = ours.exchange({ECDH}(), theirs.public_key())
            return {"ours": ours, "theirs": theirs, "secret": secret}
        """, named="ecdh(p256|secp256r1|prime256v1)?", also="ec(p256|secp256r1|prime256v1|publickey)?|(nist)?p256|secp256r1|prime256v1"),
    "ffdhe2048": Use(
        "key exchange", "DH 2048", f"{LIBRARY}.asymmetric.dh", {"DHParameterNumbers": "Numbers"}, """
            parameters = {DHParameterNumbers}(PRIME, 2).parameters()
            ours, theirs = parameters.generate_private_key(), parameters.generate_private_key()
            secret = ours.exchange(theirs.public_key())
            return {"ours": ours, "theirs": theirs, "secret": secret}
        """, named="(ffdhe?|dh|diffiehellman)(2048)?", constants=(f'PRIME = int("{FFDHE2048}", 16)',)),
    "mlkem768": Use(
        "key exchange", "ML-KEM-768", f"{LIBRARY}.asymmetric.mlkem", {"MLKEM768PrivateKey": "PrivateKey"}, """
            key = {MLKEM768PrivateKey}.generate()
            secret, sealed = key.public_key().encapsulate()
            return {"key": key, "secret": secret, "sealed": sealed}
        """, named="mlkem768", also="mlkem"),
    # ---------------------------------------------------------------- signature
    "ed25519": Use(
        "signature", "Ed25519", f"{LIBRARY}.asymmetric.ed25519", {"Ed25519PrivateKey": "PrivateKey"}, """
            key = {Ed25519PrivateKey}.generate()
            return {"key": key, "signature": key.sign(message)}
        """, named="(id)?ed25519", also="eddsa"),
    "ed448": Use(
        "signature", "Ed448", f"{LIBRARY}.asymmetric.ed448", {"Ed448PrivateKey": "PrivateKey"}, """
            key = {Ed448PrivateKey}.generate()
            return {"key": key, "signature": key.sign(message)}
        """, named="(id)?ed448", also="eddsa"),
    "ecdsa-p384": Use(  # not P-256: cdxgen has one component per curve, and ecdh-p256 is in the same scan
        "signature", "ECDSA P-384", f"{LIBRARY}.asymmetric.ec",
        {"ECDSA": "Scheme", "SECP384R1": "Curve", "generate_private_key": "new_key"}, """
            key = {generate_private_key}({SECP384R1}())
            return {"key": key, "signature": key.sign(message, {ECDSA}(hashes.SHA384()))}
        """, named="ecdsa(p384|secp384r1)?((with)?sha384)?|sha384(with)?ecdsa", also="sha384|ec(p384|secp384r1|publickey)?|(nist)?p384|secp384r1",
        imports=(HASHES,)),
    "rsa-pss": Use(
        "signature", "RSA-PSS 3072", f"{LIBRARY}.asymmetric.rsa", {"generate_private_key": "new_key"}, """
            key = {generate_private_key}(public_exponent=65537, key_size=3072)
            scheme = padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.DIGEST_LENGTH)
            return {"key": key, "signature": key.sign(message, scheme, hashes.SHA256())}
        """, named="(id)?rsa(3072|encryption|(ssa)?pss)?", also="sha256|(id)?mgf1", imports=(HASHES, PADDING)),
    "dsa": Use(
        "signature", "DSA 2048", f"{LIBRARY}.asymmetric.dsa", {"generate_private_key": "new_key"}, """
            key = {generate_private_key}(key_size=2048)
            return {"key": key, "signature": key.sign(message, hashes.SHA256())}
        """, named="(id)?dsa(2048)?((with)?sha256)?", also="sha256", imports=(HASHES,)),
    "mldsa65": Use(
        "signature", "ML-DSA-65", f"{LIBRARY}.asymmetric.mldsa", {"MLDSA65PrivateKey": "PrivateKey"}, """
            key = {MLDSA65PrivateKey}.generate()
            return {"key": key, "signature": key.sign(message)}
        """, named="(id)?mldsa65", also="mldsa"),
    # ---------------------------------------------------------------- encryption
    "rsa-oaep": Use(
        "encryption", "RSA-OAEP 3072", f"{LIBRARY}.asymmetric.rsa", {"generate_private_key": "new_key"}, """
            key = {generate_private_key}(public_exponent=65537, key_size=3072)
            scheme = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
            return {"key": key, "sealed": key.public_key().encrypt(message, scheme)}
        """, named="(id)?rsa(3072|encryption|(es)?oaep)?", also="sha256|(id)?mgf1", imports=(HASHES, PADDING)),
    "aes256-gcm": Use(
        "encryption", "AES-256-GCM", f"{LIBRARY}.ciphers.algorithms", {"AES256": "Algorithm"}, """
            key, nonce = os.urandom(32), os.urandom(12)
            encryptor = Cipher({AES256}(key), modes.GCM(nonce)).encryptor()
            sealed = encryptor.update(message) + encryptor.finalize() + encryptor.tag
            return {"key": key, "nonce": nonce, "sealed": sealed}
        """, named="(id)?aes(256)?gcm", also="aes(256)?", imports=("import os", CIPHER_AND_MODES)),
    "aes256-cbc": Use(
        "encryption", "AES-256-CBC", f"{LIBRARY}.ciphers.algorithms", {"AES256": "Algorithm"}, """
            key, nonce = os.urandom(32), os.urandom(16)
            encryptor = Cipher({AES256}(key), modes.CBC(nonce)).encryptor()
            sealed = encryptor.update(message + bytes(-len(message) % 16)) + encryptor.finalize()
            return {"key": key, "nonce": nonce, "sealed": sealed}
        """, named="(id)?aes(256)?cbc", also="aes(256)?", imports=("import os", CIPHER_AND_MODES)),
    "aes256-ctr": Use(
        "encryption", "AES-256-CTR", f"{LIBRARY}.ciphers.algorithms", {"AES256": "Algorithm"}, """
            key, nonce = os.urandom(32), os.urandom(16)
            encryptor = Cipher({AES256}(key), modes.CTR(nonce)).encryptor()
            return {"key": key, "nonce": nonce, "sealed": encryptor.update(message) + encryptor.finalize()}
        """, named="(id)?aes(256)?ctr", also="aes(256)?", imports=("import os", CIPHER_AND_MODES)),
    "chacha20": Use(
        "encryption", "ChaCha20", f"{LIBRARY}.ciphers.algorithms", {"ChaCha20": "Algorithm"}, """
            key, nonce = os.urandom(32), os.urandom(16)
            encryptor = Cipher({ChaCha20}(key, nonce), None).encryptor()
            return {"key": key, "nonce": nonce, "sealed": encryptor.update(message) + encryptor.finalize()}
        """, named="chacha20", imports=("import os", CIPHER)),
    "tripledes": Use(
        "encryption", "Triple DES", "cryptography.hazmat.decrepit.ciphers.algorithms", {"TripleDES": "Algorithm"}, """
            key, nonce = os.urandom(24), os.urandom(8)
            encryptor = Cipher({TripleDES}(key), modes.CBC(nonce)).encryptor()
            sealed = encryptor.update(message + bytes(-len(message) % 8)) + encryptor.finalize()
            return {"key": key, "nonce": nonce, "sealed": sealed}
        """, named="(3des|tripledes|tdea|desede3?)(cbc)?", imports=("import os", CIPHER_AND_MODES)),
    "aesgcm": Use(
        "encryption", "AES-256-GCM", f"{LIBRARY}.ciphers.aead", {"AESGCM": "Algorithm"}, """
            key, nonce = {AESGCM}.generate_key(bit_length=256), os.urandom(12)
            return {"key": key, "nonce": nonce, "sealed": {AESGCM}(key).encrypt(nonce, message, None)}
        """, named="(id)?aes(256)?gcm", also="aes(256)?", imports=("import os",)),
    "aesccm": Use(
        "encryption", "AES-256-CCM", f"{LIBRARY}.ciphers.aead", {"AESCCM": "Algorithm"}, """
            key, nonce = {AESCCM}.generate_key(bit_length=256), os.urandom(12)
            return {"key": key, "nonce": nonce, "sealed": {AESCCM}(key).encrypt(nonce, message, None)}
        """, named="(id)?aes(256)?ccm", also="aes(256)?", imports=("import os",)),
    "aesocb3": Use(
        "encryption", "AES-256-OCB", f"{LIBRARY}.ciphers.aead", {"AESOCB3": "Algorithm"}, """
            key, nonce = {AESOCB3}.generate_key(bit_length=256), os.urandom(12)
            return {"key": key, "nonce": nonce, "sealed": {AESOCB3}(key).encrypt(nonce, message, None)}
        """, named="(id)?aes(256)?ocb3?", also="aes(256)?", imports=("import os",)),
    "chacha20poly1305": Use(
        "encryption", "ChaCha20-Poly1305", f"{LIBRARY}.ciphers.aead", {"ChaCha20Poly1305": "Algorithm"}, """
            key, nonce = {ChaCha20Poly1305}.generate_key(), os.urandom(12)
            return {"key": key, "nonce": nonce, "sealed": {ChaCha20Poly1305}(key).encrypt(nonce, message, None)}
        """, named="chacha20poly1305", also="chacha20|poly1305", imports=("import os",)),
    "fernet": Use(
        "encryption", "Fernet", "cryptography.fernet", {"Fernet": "Recipe"}, """
            key = {Fernet}.generate_key()
            return {"key": key, "sealed": {Fernet}(key).encrypt(message)}
        """, named="fernet|aes128cbc", also=f"aes(128)?|{HMAC}"),
    # ---------------------------------------------------------------- hash
    "sha256": Use(
        "hash", "SHA-256", f"{LIBRARY}.hashes", {"SHA256": "Algorithm", "Hash": "Digest"}, """
            digest = {Hash}({SHA256}())
            digest.update(message)
            return {"digest": digest.finalize()}
        """, named="sha256", also="sha2"),
    "sha3-256": Use(
        "hash", "SHA3-256", f"{LIBRARY}.hashes", {"SHA3_256": "Algorithm", "Hash": "Digest"}, """
            digest = {Hash}({SHA3_256}())
            digest.update(message)
            return {"digest": digest.finalize()}
        """, named="sha3256", also="sha3"),
    "blake2b": Use(
        "hash", "BLAKE2b", f"{LIBRARY}.hashes", {"BLAKE2b": "Algorithm", "Hash": "Digest"}, """
            digest = {Hash}({BLAKE2b}(64))
            digest.update(message)
            return {"digest": digest.finalize()}
        """, named="blake2b(512)?", also="blake2"),
    "sha1": Use(
        "hash", "SHA-1", f"{LIBRARY}.hashes", {"SHA1": "Algorithm", "Hash": "Digest"}, """
            digest = {Hash}({SHA1}())
            digest.update(message)
            return {"digest": digest.finalize()}
        """, named="sha1"),
    "md5": Use(
        "hash", "MD5", f"{LIBRARY}.hashes", {"MD5": "Algorithm", "Hash": "Digest"}, """
            digest = {Hash}({MD5}())
            digest.update(message)
            return {"digest": digest.finalize()}
        """, named="md5"),
    # ---------------------------------------------------------------- authentication
    "hmac-sha256": Use(
        "authentication", "HMAC-SHA-256", f"{LIBRARY}.hmac", {"HMAC": "Tag"}, """
            key = os.urandom(32)
            tag = {HMAC}(key, hashes.SHA256())
            tag.update(message)
            return {"key": key, "tag": tag.finalize()}
        """, named="hmac((with)?sha256)?", also="sha256", imports=("import os", HASHES)),
    "aes-cmac": Use(
        "authentication", "AES-256-CMAC", f"{LIBRARY}.cmac", {"CMAC": "Tag"}, """
            key = os.urandom(32)
            tag = {CMAC}(AES256(key))
            tag.update(message)
            return {"key": key, "tag": tag.finalize()}
        """, named="(aes(256)?)?cmac", also="aes(256)?", imports=("import os", f"from {LIBRARY}.ciphers.algorithms import AES256")),
    "poly1305": Use(
        "authentication", "Poly1305", f"{LIBRARY}.poly1305", {"Poly1305": "Tag"}, """
            key = os.urandom(32)
            tag = {Poly1305}(key)
            tag.update(message)
            return {"key": key, "tag": tag.finalize()}
        """, named="poly1305", imports=("import os",)),
    # ---------------------------------------------------------------- key derivation
    "hkdf": Use(
        "key derivation", "HKDF-SHA-256", f"{LIBRARY}.kdf.hkdf", {"HKDF": "Derivation"}, """
            salt = os.urandom(16)
            derived = {HKDF}(algorithm=hashes.SHA256(), length=32, salt=salt, info=None).derive(message)
            return {"salt": salt, "derived": derived}
        """, named="hkdf((with)?sha256)?", also=HMAC, imports=("import os", HASHES)),
    "pbkdf2": Use(
        "key derivation", "PBKDF2-HMAC-SHA-256", f"{LIBRARY}.kdf.pbkdf2", {"PBKDF2HMAC": "Derivation"}, """
            salt = os.urandom(16)
            derived = {PBKDF2HMAC}(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000).derive(message)
            return {"salt": salt, "derived": derived}
        """, named="pbkdf2((with)?hmac((with)?sha256)?)?", also=HMAC, imports=("import os", HASHES)),
    "scrypt": Use(
        "key derivation", "scrypt", f"{LIBRARY}.kdf.scrypt", {"Scrypt": "Derivation"}, """
            salt = os.urandom(16)
            derived = {Scrypt}(salt=salt, length=32, n=2**14, r=8, p=1).derive(message)
            return {"salt": salt, "derived": derived}
        """, named="scrypt", imports=("import os",)),
    "argon2id": Use(
        "key derivation", "Argon2id", f"{LIBRARY}.kdf.argon2", {"Argon2id": "Derivation"}, """
            salt = os.urandom(16)
            derived = {Argon2id}(salt=salt, length=32, iterations=3, lanes=4, memory_cost=65536).derive(message)
            return {"salt": salt, "derived": derived}
        """, named="argon2id", also="argon2", imports=("import os",)),
}


def body(use: Use, written: dict[str, str]) -> list[str]:
    """The lines of the function, with each name of the library as this program writes it."""
    return re.sub(r"\{(\w+)\}", lambda match: written[match[1]], dedent(use.lines).strip()).split("\n")
