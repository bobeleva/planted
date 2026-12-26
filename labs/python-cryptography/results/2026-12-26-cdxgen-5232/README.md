# cdxgen 14.0.0

2026-12-26, Linux x86_64. A checkout at 0b54aaac8, Node.js v24.24.0. Options: `-t python --include-crypto --evidence --deep --spec-version 1.7 --no-install-deps`. The programs were run before the scan, with Python 3.12.16.

204 programs, 34 uses of the library in 6 ways of importing it:

|  | name | module | full | module_alias | alias | assigned | all |
| --- | --- | --- | --- | --- | --- | --- | --- |
| the algorithm is named | 31 | 31 | 31 | 31 | 23 | 0 | 147 |
| only something less exact or something else that is true is named, such as the hash inside a signature | 0 | 0 | 0 | 0 | 2 | 2 | 4 |
| an algorithm is named that the program does not use | 1 | 1 | 1 | 1 | 0 | 0 | 4 |
| no algorithm is named | 2 | 2 | 2 | 2 | 9 | 32 | 49 |

What the CBOM names at each program. `yes` stands for the algorithm itself, `-` for nothing:

| The program uses | name | module | full | module_alias | alias | assigned |
| --- | --- | --- | --- | --- | --- | --- |
| X25519, `x25519.X25519PrivateKey` | yes | yes | yes | yes | yes | - |
| X448, `x448.X448PrivateKey` | yes | yes | yes | yes | yes | - |
| ECDH P-256, `ec.ECDH` | ECDSA-P256 | ECDSA-P256 | ECDSA-P256 | ECDSA-P256 | - | - |
| DH 2048, `dh.DHParameterNumbers` | yes | yes | yes | yes | yes | - |
| ML-KEM-768, `mlkem.MLKEM768PrivateKey` | - | - | - | - | - | - |
| Ed25519, `ed25519.Ed25519PrivateKey` | yes | yes | yes | yes | yes | - |
| Ed448, `ed448.Ed448PrivateKey` | yes | yes | yes | yes | yes | - |
| ECDSA P-384, `ec.ECDSA` | yes | yes | yes | yes | yes | - |
| RSA-PSS 3072, `rsa.generate_private_key` | yes | yes | yes | yes | yes | SHA-256 |
| DSA 2048, `dsa.generate_private_key` | yes | yes | yes | yes | yes | SHA-256 |
| ML-DSA-65, `mldsa.MLDSA65PrivateKey` | yes | yes | yes | yes | yes | - |
| RSA-OAEP 3072, `rsa.generate_private_key` | yes | yes | yes | yes | yes | - |
| AES-256-GCM, `algorithms.AES256` | yes | yes | yes | yes | yes | - |
| AES-256-CBC, `algorithms.AES256` | yes | yes | yes | yes | yes | - |
| AES-256-CTR, `algorithms.AES256` | yes | yes | yes | yes | yes | - |
| ChaCha20, `algorithms.ChaCha20` | yes | yes | yes | yes | yes | - |
| Triple DES, `algorithms.TripleDES` | yes | yes | yes | yes | - | - |
| AES-256-GCM, `aead.AESGCM` | yes | yes | yes | yes | yes | - |
| AES-256-CCM, `aead.AESCCM` | yes | yes | yes | yes | yes | - |
| AES-256-OCB, `aead.AESOCB3` | yes | yes | yes | yes | yes | - |
| ChaCha20-Poly1305, `aead.ChaCha20Poly1305` | yes | yes | yes | yes | yes | - |
| Fernet, `fernet.Fernet` | yes | yes | yes | yes | yes | - |
| SHA-256, `hashes.SHA256` | yes | yes | yes | yes | - | - |
| SHA3-256, `hashes.SHA3_256` | yes | yes | yes | yes | - | - |
| BLAKE2b, `hashes.BLAKE2b` | yes | yes | yes | yes | yes | - |
| SHA-1, `hashes.SHA1` | yes | yes | yes | yes | - | - |
| MD5, `hashes.MD5` | yes | yes | yes | yes | - | - |
| HMAC-SHA-256, `hmac.HMAC` | yes | yes | yes | yes | SHA-256 | - |
| AES-256-CMAC, `cmac.CMAC` | yes | yes | yes | yes | yes | - |
| Poly1305, `poly1305.Poly1305` | - | - | - | - | - | - |
| HKDF-SHA-256, `hkdf.HKDF` | yes | yes | yes | yes | yes | - |
| PBKDF2-HMAC-SHA-256, `pbkdf2.PBKDF2HMAC` | yes | yes | yes | yes | SHA-256 | - |
| scrypt, `scrypt.Scrypt` | yes | yes | yes | yes | - | - |
| Argon2id, `argon2.Argon2id` | yes | yes | yes | yes | yes | - |

Controls at which the CBOM names an algorithm: 0 of 13.

For information: in the same run atom's `usages` slice ties the calls of 204 of 204 programs to the library's own names, and has a call of an algorithm at 0 of 13 controls.
