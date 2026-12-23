# cdxgen 13.11.0

2026-12-23, Linux x86_64. Image `ghcr.io/cdxgen/cdxgen:13.11.0` (ghcr.io/cdxgen/cdxgen@sha256:d164c809d84472f0638910200f5d319a32673564c9e49adec9e734e598fe6cd5), Node.js v26.15.1. Read before the scans by openssl (OpenSSL 3.5.5 27 Jan 2026), PyYAML (6.0.3), kubectl (Client Version: v1.37.4).

120 certificates in 56 files, and 14 controls. Certificates named at their file, with their Secret and entry:

| What the file is | directory | rootfs |
| --- | --- | --- |
| one Secret, nothing around it | 10 of 10 | 10 of 10 |
| two Secrets, separated by `---` | 20 of 20 | 20 of 20 |
| `kind: List` with one Secret | 0 of 10 | 0 of 10 |
| `kind: List` with a ConfigMap, a Secret, an Opaque Secret and a second Secret | 0 of 20 | 0 of 20 |
| a ConfigMap, then `---`, then a `kind: List` with two Secrets | 0 of 20 | 0 of 20 |
| `kind: SecretList`, each item with its own kind | 0 of 20 | 0 of 20 |
| `kind: SecretList`, items without kind, as the API server returns them | 0 of 20 | 0 of 20 |

Certificates named where there is none, or twice at one place, or with another Secret or entry: directory 0, rootfs 0. Private keys that can be read in the CBOM: directory 0, rootfs 0.
