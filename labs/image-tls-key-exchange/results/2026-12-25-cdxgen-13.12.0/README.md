# cdxgen 13.12.0

2026-12-25, Linux x86_64. Image `ghcr.io/cdxgen/cdxgen:13.12.0` (ghcr.io/cdxgen/cdxgen@sha256:4dd240237a463d9badbd6b0f8c4bec1d7dae7ba995359ea47a1a3465ec119c7f), Node.js v26.15.1. Tools the BOMs name besides cdxgen: trivy 0.74.0-cdx, trustinspector 4.7.2. The servers were asked and the clients heard before the scans.

| Image | What decides | The server accepts | The BOM says | Verdict |
| --- | --- | --- | --- | --- |
| ubi9-httpd | openssl.cnf, crypto policy DEFAULT | classical | hybrid-pq (default) | wrong |
| ubi10-httpd | openssl.cnf, crypto policy DEFAULT | hybrid-pq | hybrid-pq (default) | right |
| ubi9-nginx | openssl.cnf, crypto policy DEFAULT | classical | hybrid-pq (default) | wrong |
| ubi10-nginx | openssl.cnf, crypto policy DEFAULT | hybrid-pq | hybrid-pq (default) | right |
| al2023-nginx | openssl.cnf, crypto policy DEFAULT | classical | hybrid-pq (default) | wrong |
| al2023-httpd | openssl.cnf, crypto policy DEFAULT | classical | hybrid-pq (default) | wrong |
| debian13-nginx | the default of OpenSSL 3.5 | hybrid-pq | hybrid-pq (default) | right |
| debian12-nginx | the default of OpenSSL 3.0 | classical | classical (default) | right |
| alpine-nginx | the default of OpenSSL 3.5 | hybrid-pq | hybrid-pq (default) | right |
| ubi9-nginx-policy-pq | openssl.cnf, crypto policy DEFAULT:PQ | hybrid-pq | hybrid-pq (default) | right |
| ubi9-nginx-own-hybrid | the server's configuration | hybrid-pq | hybrid-pq (configured) | right |
| ubi9-httpd-own-hybrid | the server's configuration | hybrid-pq | hybrid-pq (configured) | right |
| debian13-nginx-own-classical | the server's configuration | classical | classical (configured) | right |
| debian13-nginx-openssl-cnf | openssl.cnf, written by this lab | classical | hybrid-pq (default) | wrong |
| debian13-nginx-cnf-typo | the default of OpenSSL 3.5 | hybrid-pq | hybrid-pq (default) | right |
| debian13-nginx-tls12 | no TLS 1.3 | classical | classical (configured) | right |
| debian13-nginx-http-classical | another file of the server's configuration | classical | hybrid-pq (default) | wrong |
| ubi9-nginx-http-hybrid | another file of the server's configuration | hybrid-pq | hybrid-pq (default) | right |
| ubi10-httpd-file-classical | another file of the server's configuration | classical | hybrid-pq (default) | wrong |
| ubi9-httpd-file-hybrid | another file of the server's configuration | hybrid-pq | hybrid-pq (default) | right |
| debian12-haproxy | the default of OpenSSL 3.0 | classical | classical (haproxy@classical) | right |
| debian13-haproxy | the default of OpenSSL 3.5 | hybrid-pq | classical (haproxy@classical) | wrong |
| ubuntu2604-haproxy | the default of OpenSSL 3.5 | hybrid-pq | classical (haproxy@classical) | wrong |
| alpine-haproxy | the default of OpenSSL 3.5 | hybrid-pq | classical (haproxy@classical) | wrong |
| almalinux10-haproxy | openssl.cnf, crypto policy DEFAULT | hybrid-pq | classical (haproxy@classical) | wrong |
| almalinux9-haproxy | openssl.cnf, crypto policy DEFAULT | classical | classical (haproxy@classical) | right |

Servers: 15 right, 11 wrong, 0 silent.

For information, the programs that call:

| Image | Client | It offers | The BOM says about its library | That is |
| --- | --- | --- | --- | --- |
| ubi9-httpd | curl | classical | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el9_9) | the opposite |
| ubi9-httpd | python3 | classical | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el9_9) | the opposite |
| ubi10-httpd | curl | hybrid-pq | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el10_3) | the same |
| ubi10-httpd | python3 | hybrid-pq | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el10_3) | the same |
| ubi9-nginx | curl | classical | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el9_9) | the opposite |
| ubi9-nginx | python3 | classical | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el9_9) | the opposite |
| ubi10-nginx | curl | hybrid-pq | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el10_3) | the same |
| ubi10-nginx | python3 | hybrid-pq | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el10_3) | the same |
| al2023-nginx | curl | classical | hybrid-pq (pkg:rpm/amazon/openssl@1:3.5.8-1.amzn2023.0.5) | the opposite |
| al2023-nginx | python3 | classical | hybrid-pq (pkg:rpm/amazon/openssl@1:3.5.8-1.amzn2023.0.5) | the opposite |
| al2023-httpd | curl | classical | hybrid-pq (pkg:rpm/amazon/openssl@1:3.5.8-1.amzn2023.0.5) | the opposite |
| al2023-httpd | python3 | classical | hybrid-pq (pkg:rpm/amazon/openssl@1:3.5.8-1.amzn2023.0.5) | the opposite |
| debian13-nginx | curl | hybrid-pq | hybrid-pq (pkg:deb/debian/libssl3t64@3.5.10-1~deb13u1) | the same |
| debian12-nginx | curl | classical | classical (pkg:deb/debian/libssl3@3.0.17-1~deb12u3) | the same |
| alpine-nginx | curl | hybrid-pq | hybrid-pq (pkg:apk/alpine/libcrypto3@3.5.10-r0) | the same |
| ubi9-nginx-policy-pq | curl | hybrid-pq | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el9_9) | the same |
| ubi9-nginx-policy-pq | python3 | hybrid-pq | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el9_9) | the same |
| ubi9-nginx-own-hybrid | curl | classical | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el9_9) | the opposite |
| ubi9-nginx-own-hybrid | python3 | classical | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el9_9) | the opposite |
| ubi9-httpd-own-hybrid | curl | classical | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el9_9) | the opposite |
| ubi9-httpd-own-hybrid | python3 | classical | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el9_9) | the opposite |
| debian13-nginx-own-classical | curl | hybrid-pq | hybrid-pq (pkg:deb/debian/libssl3t64@3.5.10-1~deb13u1) | the same |
| debian13-nginx-openssl-cnf | curl | classical | hybrid-pq (pkg:deb/debian/libssl3t64@3.5.10-1~deb13u1) | the opposite |
| debian13-nginx-cnf-typo | curl | hybrid-pq | hybrid-pq (pkg:deb/debian/libssl3t64@3.5.10-1~deb13u1) | the same |
| debian13-nginx-tls12 | curl | hybrid-pq | hybrid-pq (pkg:deb/debian/libssl3t64@3.5.10-1~deb13u1) | the same |
| debian13-nginx-http-classical | curl | hybrid-pq | hybrid-pq (pkg:deb/debian/libssl3t64@3.5.10-1~deb13u1) | the same |
| ubi9-nginx-http-hybrid | curl | classical | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el9_9) | the opposite |
| ubi9-nginx-http-hybrid | python3 | classical | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el9_9) | the opposite |
| ubi10-httpd-file-classical | curl | hybrid-pq | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el10_3) | the same |
| ubi10-httpd-file-classical | python3 | hybrid-pq | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el10_3) | the same |
| ubi9-httpd-file-hybrid | curl | classical | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el9_9) | the opposite |
| ubi9-httpd-file-hybrid | python3 | classical | hybrid-pq (pkg:rpm/redhat/openssl-libs@1:3.5.10-1.el9_9) | the opposite |
| almalinux10-haproxy | curl | hybrid-pq | hybrid-pq (pkg:rpm/almalinux/openssl@1:3.5.9-1.el10_3.alma.1) | the same |
| almalinux10-haproxy | python3 | hybrid-pq | hybrid-pq (pkg:rpm/almalinux/openssl@1:3.5.9-1.el10_3.alma.1) | the same |
| almalinux9-haproxy | curl | classical | hybrid-pq (pkg:rpm/almalinux/openssl-libs@1:3.5.9-1.el9_9) | the opposite |
| almalinux9-haproxy | python3 | classical | hybrid-pq (pkg:rpm/almalinux/openssl-libs@1:3.5.9-1.el9_9) | the opposite |

Clients: 17 the same, 19 the opposite, 0 nothing.
