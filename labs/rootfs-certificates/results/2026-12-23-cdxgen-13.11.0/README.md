# cdxgen 13.11.0, trustinspector 4.6.0

2026-12-23, Linux x86_64. Image `ghcr.io/cdxgen/cdxgen:13.11.0`. Read before the scans by openssl (OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026)) and keytool (openjdk version "21.0.13.1" 2026-11-17 LTS).

128 certificates in 112 files, and 64 controls.

## Certificates named at their file

| Scan | Without the plugin | With the plugin | Only without it | Only with it |
| --- | --- | --- | --- | --- |
| directory | 112 of 128 | 128 of 128 | 0 | 16 |
| rootfs | 89 of 128 | 71 of 128 | 34 | 16 |
| image, WORKDIR /app | 93 of 128 | 85 of 128 | 24 | 16 |
| image, no WORKDIR | 109 of 128 | 121 of 128 | 4 | 16 |

Over both runs of each scan, certificates named at a file that does not hold them, certificates listed as more than one component, and private keys not named at their file: directory: 0, 0, 0; rootfs: 0, 0, 0; image, WORKDIR /app: 0, 0, 0; image, no WORKDIR: 0, 0, 0.

## rootfs: by directory

| Directory | Covered by | Without the plugin | With the plugin | Forms lost with it |
| --- | --- | --- | --- | --- |
| `/etc/ssl/certs` | plugin | 6 of 8 | 7 of 8 | none |
| `/etc/pki/tls/certs` | plugin | 6 of 8 | 7 of 8 | none |
| `/etc/nginx/tls` | plugin | 5 of 8 | 6 of 8 | none |
| `/etc/letsencrypt/live/app` | plugin | 5 of 8 | 6 of 8 | none |
| `/etc/kubernetes/pki` | plugin | 7 of 8 | 6 of 8 | k8s-data, k8s-stringdata |
| `/opt/app/certs` | application | 7 of 8 | 8 of 8 | none |
| `/app/certs` | application | 7 of 8 | 8 of 8 | none |
| `/home/app/certs` | application | 7 of 8 | 8 of 8 | none |
| `/var/lib/app/certs` | application | 7 of 8 | 8 of 8 | none |
| `/etc/tls` | neither | 4 of 8 | 1 of 8 | pem, bundle, pkcs7 |
| `/etc/app` | neither | 4 of 8 | 1 of 8 | pem, bundle, pkcs7 |
| `/etc/postgresql/ssl` | neither | 4 of 8 | 1 of 8 | pem, bundle, pkcs7 |
| `/srv/app/certs` | neither | 6 of 8 | 1 of 8 | pem, bundle, pkcs7, k8s-data, k8s-stringdata |
| `/data/certs` | neither | 4 of 8 | 1 of 8 | pem, bundle, pkcs7 |
| `/usr/local/app/certs` | neither | 4 of 8 | 1 of 8 | pem, bundle, pkcs7 |
| `/run/secrets/app` | neither | 6 of 8 | 1 of 8 | pem, bundle, pkcs7, k8s-data, k8s-stringdata |

## image, WORKDIR /app: by directory

| Directory | Without the plugin | With the plugin | Forms lost with it |
| --- | --- | --- | --- |
| `/etc/ssl/certs` | 6 of 8 | 7 of 8 | none |
| `/etc/pki/tls/certs` | 6 of 8 | 7 of 8 | none |
| `/etc/nginx/tls` | 5 of 8 | 6 of 8 | none |
| `/etc/letsencrypt/live/app` | 5 of 8 | 6 of 8 | none |
| `/etc/kubernetes/pki` | 7 of 8 | 6 of 8 | k8s-data, k8s-stringdata |
| `/opt/app/certs` | 7 of 8 | 8 of 8 | none |
| `/app/certs` | 7 of 8 | 8 of 8 | none |
| `/home/app/certs` | 7 of 8 | 8 of 8 | none |
| `/var/lib/app/certs` | 7 of 8 | 8 of 8 | none |
| `/etc/tls` | 4 of 8 | 1 of 8 | pem, bundle, pkcs7 |
| `/etc/app` | 4 of 8 | 1 of 8 | pem, bundle, pkcs7 |
| `/etc/postgresql/ssl` | 4 of 8 | 1 of 8 | pem, bundle, pkcs7 |
| `/srv/app/certs` | 7 of 8 | 8 of 8 | none |
| `/data/certs` | 7 of 8 | 8 of 8 | none |
| `/usr/local/app/certs` | 4 of 8 | 1 of 8 | pem, bundle, pkcs7 |
| `/run/secrets/app` | 6 of 8 | 1 of 8 | pem, bundle, pkcs7, k8s-data, k8s-stringdata |

## image, no WORKDIR: by directory

| Directory | Without the plugin | With the plugin | Forms lost with it |
| --- | --- | --- | --- |
| `/etc/ssl/certs` | 7 of 8 | 8 of 8 | none |
| `/etc/pki/tls/certs` | 7 of 8 | 8 of 8 | none |
| `/etc/nginx/tls` | 7 of 8 | 8 of 8 | none |
| `/etc/letsencrypt/live/app` | 7 of 8 | 8 of 8 | none |
| `/etc/kubernetes/pki` | 7 of 8 | 8 of 8 | none |
| `/opt/app/certs` | 7 of 8 | 8 of 8 | none |
| `/app/certs` | 7 of 8 | 8 of 8 | none |
| `/home/app/certs` | 7 of 8 | 8 of 8 | none |
| `/var/lib/app/certs` | 7 of 8 | 8 of 8 | none |
| `/etc/tls` | 7 of 8 | 8 of 8 | none |
| `/etc/app` | 7 of 8 | 8 of 8 | none |
| `/etc/postgresql/ssl` | 7 of 8 | 8 of 8 | none |
| `/srv/app/certs` | 7 of 8 | 8 of 8 | none |
| `/data/certs` | 7 of 8 | 8 of 8 | none |
| `/usr/local/app/certs` | 4 of 8 | 1 of 8 | pem, bundle, pkcs7 |
| `/run/secrets/app` | 7 of 8 | 8 of 8 | none |
