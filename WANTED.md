# Wanted

Cases and adapters nobody has written yet. Each is one pull request; see
`CONTRIBUTING.md`. If you start one, open an issue so two people do not write
the same case.

## Cases

Network

- SSH server: host keys of several types, and the key-exchange algorithms it offers
- hybrid ML-KEM key exchange in HAProxy or Envoy, not only nginx and `openssl s_server`
- a server that is configured for a post-quantum group but falls back for every real client
- IPsec/IKE (strongSwan) and WireGuard configurations

Filesystem

- SSH user keys and `authorized_keys`
- a CMS/PKCS#7 signed file, with its signer and digest algorithms
- a certificate whose EC public key uses a compressed point
- a BCFKS or BKS (BouncyCastle) keystore
- a Kubernetes Secret whose value is base64 of DER, or of a keystore, not of PEM
- an OpenPGP keyring
- DNSSEC zone keys

Source

- Java: JCA and BouncyCastle, including ML-KEM and ML-DSA
- Go: `crypto/*`, including calls whose result is not bound to a variable
- Python: PyCryptodome and liboqs bindings
- Rust: ring, rustls, RustCrypto
- JavaScript/TypeScript: WebCrypto and JWT libraries; TypeScript sources
- an algorithm passed in as a string from another file

Config

- `java.security` and JVM flags that choose algorithms
- an algorithm chosen by an environment variable
- JWT settings (`RS256`, `ES256`) in an application configuration file
- TLS settings in Apache httpd and HAProxy configuration files

Binary

- a stripped binary with a statically linked library
- firmware unpacked to a directory

## Adapters

For any tool that inventories cryptography. A CycloneDX CBOM, the JSON of
testssl.sh and the JSON of SSLyze are covered; other tools with their own
output format need an adapter each, and every adapter needs a real output as a
fixture.

- network: sslscan, pqaudit, nmap `ssl-enum-ciphers`, and a scanner that writes a CBOM for a port
- SSH: ssh-audit, once there is an SSH case

## Seeds

Forms of seed that `planted/seed.py` does not plant yet:

- SSH keys and `authorized_keys`
- BCFKS and BKS stores
- a decoy: a file with a key's ending that holds no key, to count what a tool reports that is not there
- settings: a TLS group or a cipher list written into a configuration file the system already has

## Scoring

- match by location as well as by algorithm, so two keys of one size are two findings
- cipher suites, signature hashes and protocol versions in the truth
