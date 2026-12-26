# cdxgen 13.12.0

2026-12-26, Linux x86_64. Image `ghcr.io/cdxgen/cdxgen:13.12.0` (ghcr.io/cdxgen/cdxgen@sha256:4dd240237a463d9badbd6b0f8c4bec1d7dae7ba995359ea47a1a3465ec119c7f), Node.js v26.15.1. Options: `-t python --include-crypto --evidence --deep --spec-version 1.7 --no-install-deps`. The programs were run before the scan, with Python 3.12.16.

204 programs, 34 uses of the library in 6 ways of importing it:

|  | name | module | full | module_alias | alias | assigned | all |
| --- | --- | --- | --- | --- | --- | --- | --- |
| the algorithm is named | 13 | 14 | 13 | 13 | 0 | 0 | 53 |
| only something less exact or something else that is true is named, such as the hash inside a signature | 4 | 4 | 4 | 4 | 7 | 2 | 25 |
| an algorithm is named that the program does not use | 2 | 2 | 2 | 2 | 1 | 0 | 9 |
| no algorithm is named | 15 | 14 | 15 | 15 | 26 | 32 | 117 |

What the CBOM names at each program. `yes` stands for the algorithm itself, `-` for nothing:

| The program uses | name | module | full | module_alias | alias | assigned |
| --- | --- | --- | --- | --- | --- | --- |
| X25519, `x25519.X25519PrivateKey` | - | - | - | - | - | - |
| X448, `x448.X448PrivateKey` | - | - | - | - | - | - |
| ECDH P-256, `ec.ECDH` | ECDSA-P256 | ECDSA-P256 | ECDSA-P256 | ECDSA-P256 | - | - |
| DH 2048, `dh.DHParameterNumbers` | - | yes | - | - | - | - |
| ML-KEM-768, `mlkem.MLKEM768PrivateKey` | - | - | - | - | - | - |
| Ed25519, `ed25519.Ed25519PrivateKey` | - | - | - | - | - | - |
| Ed448, `ed448.Ed448PrivateKey` | - | - | - | - | - | - |
| ECDSA P-384, `ec.ECDSA` | yes | yes | yes | yes | SHA-384 | - |
| RSA-PSS 3072, `rsa.generate_private_key` | SHA-256 | SHA-256 | SHA-256 | SHA-256 | SHA-256 | SHA-256 |
| DSA 2048, `dsa.generate_private_key` | SHA-256 | SHA-256 | SHA-256 | SHA-256 | SHA-256 | SHA-256 |
| ML-DSA-65, `mldsa.MLDSA65PrivateKey` | - | - | - | - | - | - |
| RSA-OAEP 3072, `rsa.generate_private_key` | SHA-256 | SHA-256 | SHA-256 | SHA-256 | SHA-256 | - |
| AES-256-GCM, `algorithms.AES256` | yes | yes | yes | yes | - | - |
| AES-256-CBC, `algorithms.AES256` | yes | yes | yes | yes | - | - |
| AES-256-CTR, `algorithms.AES256` | - | - | - | - | - | - |
| ChaCha20, `algorithms.ChaCha20` | - | - | - | - | - | - |
| Triple DES, `algorithms.TripleDES` | yes | yes | yes | yes | - | - |
| AES-256-GCM, `aead.AESGCM` | - | - | - | - | - | - |
| AES-256-CCM, `aead.AESCCM` | - | - | - | - | - | - |
| AES-256-OCB, `aead.AESOCB3` | - | - | - | - | - | - |
| ChaCha20-Poly1305, `aead.ChaCha20Poly1305` | yes | yes | yes | yes | - | - |
| Fernet, `fernet.Fernet` | yes | yes | yes | yes | - | - |
| SHA-256, `hashes.SHA256` | yes | yes | yes | yes | - | - |
| SHA3-256, `hashes.SHA3_256` | yes | yes | yes | yes | - | - |
| BLAKE2b, `hashes.BLAKE2b` | - | - | - | - | - | - |
| SHA-1, `hashes.SHA1` | yes | yes | yes | yes | - | - |
| MD5, `hashes.MD5` | yes | yes | yes | yes | - | - |
| HMAC-SHA-256, `hmac.HMAC` | yes | yes | yes | yes | SHA-256 | - |
| AES-256-CMAC, `cmac.CMAC` | AES-256-CBC | AES-256-CBC | AES-256-CBC | AES-256-CBC | AES-256-CBC | - |
| Poly1305, `poly1305.Poly1305` | - | - | - | - | - | - |
| HKDF-SHA-256, `hkdf.HKDF` | SHA-256 | SHA-256 | SHA-256 | SHA-256 | SHA-256 | - |
| PBKDF2-HMAC-SHA-256, `pbkdf2.PBKDF2HMAC` | yes | yes | yes | yes | SHA-256 | - |
| scrypt, `scrypt.Scrypt` | yes | yes | yes | yes | - | - |
| Argon2id, `argon2.Argon2id` | - | - | - | - | - | - |

Controls at which the CBOM names an algorithm: 0 of 13.

For information: in the same run atom's `usages` slice ties the calls of 204 of 204 programs to the library's own names, and has a call of an algorithm at 0 of 13 controls.
