# The TLS key exchange of the server in a container image

A lab for [cdxgen](https://github.com/cdxgen/cdxgen), in the format of its [labs guide](https://github.com/cdxgen/.github/blob/main/labs/README.md).

It asks one question: does the BOM of an image state the key exchange that the TLS server in the image uses? On cdxgen
13.12.0 there are three kinds of image where it states the opposite:

- a crypto policy decides. On RHEL 9 and Amazon Linux 2023 the list of the default policy has no post-quantum group, and
  nginx and Apache are reported as post-quantum all the same. Red Hat's own Apache image is one of them. The image is as
  intended (on RHEL 9 the policy `DEFAULT:PQ` adds the groups); the BOM is what is wrong;
- another file of the server decides. An nginx server inherits the group list of the `http` block, and an Apache virtual
  host a server-wide one. When that list is classical, the file with the server in it is still reported as post-quantum;
- HAProxy from a distribution's package is reported as classical at any version. With OpenSSL 3.5 and no classical list
  in `openssl.cnf` it accepts a post-quantum group.

## Run it

```sh
pip install -r requirements.txt
python run.py --image ghcr.io/cdxgen/cdxgen:13.12.0              # a container image
python run.py --cdxgen cdxgen                                    # the cdxgen on PATH
python run.py --cdxgen "node /path/to/checkout/bin/cdxgen.js"    # a checkout
python run.py --image ghcr.io/cdxgen/cdxgen:13.12.0 --only ubi9-httpd,debian13-haproxy
```

One command writes the inputs, builds the images, asks every server and listens to every client on the wire, scans every
image and prints the comparison. It takes 15 to 20 minutes on a GitHub-hosted runner, without the time to pull
cdxgen.

Exit status 0 means that the BOMs state the right key exchange for every server, or that the image is marked open in the
manifest. A BOM that states nothing about a server does not pass. curl and Python are compared too, but only for
information: see Limits.

It needs Docker and Python 3.10 or later. The network is needed to pull and build the images, which is a step of its own
(`images.py`), and to pull the pinned nginx image from which the oracle runs OpenSSL. With `--image`, the scans run with
`--network none`. No container is privileged; most servers run as root inside theirs.

## What is in it

| File | What it is |
| --- | --- |
| `generate.py` | Writes a Dockerfile per image, the server's configuration and a certificate into `out/`. Fixed seed: the same bytes on every run. |
| `bases.json` | The images it starts from, pinned by digest. |
| `images.py` | Builds the images. The step that needs the network. |
| `manifest.json` | One entry per image: what decides the key exchange, what the server and the clients use, and what each reader found. Follows `case-manifest.schema.json`. |
| `oracle.py`, `tlswire.py` | Start every server and ask it, start every client and listen to it. |
| `mutants.py` | Makes eight changes to seven servers and one to a client, and checks that the oracle notices each one. |
| `run.py` | The one command. |
| `results/` | Our run: the report, what the oracle and the mutants printed, and in `facts.json` the `cdx:crypto:tls:*` properties of every BOM. |

Three things can decide the key exchange of these servers, and the first one set wins: a group list in the server's own
configuration, the group list in `openssl.cnf`, which the system's OpenSSL loads, and the default of the library. OpenSSL
3.5 has a post-quantum group in its default, OpenSSL 3.0 has none. The 26 images cover all three:

- `ubi9-httpd` and `ubi10-httpd` are Red Hat's Apache images exactly as published. They come with a TLS server that has
  no group list, and with a crypto policy: without a post-quantum group on RHEL 9, with three on RHEL 10;
- seven images have nginx or Apache with a TLS server and no group list, on UBI 9, UBI 10, Amazon Linux 2023, Debian 12,
  Debian 13 and Alpine;
- seven have one thing changed: a list in the server's configuration, the policy `DEFAULT:PQ`, a list in Debian's
  `openssl.cnf`, the same list with a typing error, or no TLS 1.3;
- four have the server's list in another file: in the `http` block of `nginx.conf` while the server stands in `conf.d`,
  or in a file of its own next to Red Hat's `ssl.conf`;
- six have HAProxy from the packages of Debian 12, Debian 13, Ubuntu 26.04, Alpine, AlmaLinux 9 and AlmaLinux 10,
  without a list.

Fifteen of them are controls (`"control": true` in the manifest): the same server where the opposite is true, or where
something else decides. Three of these are there for a fix that is too simple. In `ubi9-nginx-http-hybrid` and
`ubi9-httpd-file-hybrid` the policy is classical and the server is not, because its list stands in another file. In
`debian13-nginx-cnf-typo` the list in `openssl.cnf` says `P256` for `P-256`; OpenSSL does not know this name and drops
the whole list, so its default stands. (With a `?` in front, an unknown name is only skipped.)

cdxgen describes an nginx or Apache file when it names TLS versions, ciphers, groups or a session ticket key. So every
file that this lab writes for a server names its TLS versions.

The lab reads `effectiveKeyExchange` of the server's file. The lab's `haproxy.cfg` has none on 13.12.0, so for HAProxy
the `defaultKeyExchange` of the package counts until the file has one.

## How the answer is known

Every image is started, and its server is asked. `tlswire.py` sends one ClientHello per group, with the name of the group
and an empty key share. A TLS 1.3 server answers with a HelloRetryRequest for this group or refuses it
([RFC 8446, 4.1.1](https://www.rfc-editor.org/rfc/rfc8446#section-4.1.1)), so the answer is read from the bytes and no
TLS library takes part. The second reader is OpenSSL's own client, version 3.5. It first completes a handshake with
classical groups, which shows that the server works and which TLS version is its newest. Then it offers hybrid groups
only. Any answer that is neither a group nor a refusal stops the lab.

curl and Python are clients: they call the lab, and the groups are read from their ClientHello. A client whose call does
not arrive, as behind a firewall, is named in the report.

`hybrid-pq` means that a server accepts, or a client offers, at least one hybrid group: ML-KEM together with an elliptic
curve. `classical` means none. No server accepted ML-KEM on its own. No reader shares code with cdxgen, and none looks at
a file of the image.

The oracle was tested too. Two of the mutants change nothing but `OPENSSL_CONF`, so that the library does not load the
system's `openssl.cnf`. Red Hat's Apache and Amazon's nginx then accept a hybrid group: it is that file that keeps them
classical. `mutants.py` also found a fault in the oracle: after a refusal OpenSSL prints
`Negotiated TLS1.3 group: <NULL>`, and our second reader took this for a group. Now every change is noticed.

## Result on 13.12.0

15 servers right, 11 wrong, none silent. The images were chosen to cover the cases, so this is not an error rate. The
[report](results/2026-12-25-cdxgen-13.12.0/README.md) has one row per server and per client. The scanner was the
published image with trustinspector 4.7.2, trivy 0.74.0-cdx and Node.js 26.15.1, on Linux x86_64.

| Servers | On the wire | The BOM says |
| --- | --- | --- |
| `ubi9-httpd`, `ubi9-nginx`, `al2023-nginx`, `al2023-httpd`, `debian13-nginx-openssl-cnf`: a classical list in `openssl.cnf` | classical | hybrid-pq, source `default` |
| `debian13-nginx-http-classical`, `ubi10-httpd-file-classical`: a classical list in another file of the server | classical | hybrid-pq, source `default` |
| `debian13-haproxy`, `ubuntu2604-haproxy`, `alpine-haproxy`, `almalinux10-haproxy`: no list of their own, OpenSSL 3.5 | hybrid-pq | classical, `hybridPqFrom` `never` |
| the 15 controls | 10 hybrid-pq, 5 classical | the same |

cdxgen reads the deciding list correctly: in all seven nginx and Apache images above, the component of the file that
holds it says `classical` and `effectiveConflict=true` in the same BOM.

Seven of the 15 controls are right for another reason than the BOM gives. Five say `default` where a policy or another
file decides: `ubi10-httpd`, `ubi10-nginx`, `ubi9-nginx-policy-pq`, `ubi9-nginx-http-hybrid` and
`ubi9-httpd-file-hybrid`. The two with HAProxy have the constant `haproxy@classical`.

## Result on the fix

The maintainer's [#5232](https://github.com/cdxgen/cdxgen/pull/5232) at 0b54aaa, 26 December 2026: 26 servers right. For the 14
servers where another file decides, the new property `effectiveFrom` names that file, and the source fits for all 26. The
[report](results/2026-12-26-cdxgen-5232/README.md) has the same table.

## Without the lab

The first finding, on Red Hat's image as published:

```sh
IMAGE=registry.access.redhat.com/ubi9/httpd-24@sha256:7f5ae23919c77fc9e5f33fe5e7a23fa083b7e5108c66d29a34217c63b6f3a5b0
docker run -d --name ubi9 $IMAGE run-httpd && sleep 5
for group in X25519 X25519MLKEM768; do
  docker run --rm --network container:ubi9 nginx:1.30-trixie \
    openssl s_client -connect 127.0.0.1:8443 -tls1_3 -groups $group </dev/null 2>&1 | grep -oE "^New, TLS.*|SSL alert number.*"
done
#   New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
#   SSL alert number 40
docker rm -f ubi9
npx -y @cdxgen/cdxgen@13.12.0 -t docker --include-crypto -o bom.json $IMAGE
jq -r '.components[] | select(.cryptoProperties.protocolProperties.type == "tls") | [."bom-ref", (.properties[] | select(.name | test("tls:effective(KeyExchange|Source)$")) | .value)] | @tsv' bom.json
#   crypto/protocol/tls-config/%2Fetc%2Fhttpd%2Fconf.d%2Fssl.conf   hybrid-pq   default
#   crypto/protocol/tls-config/%2Fetc%2Fpki%2Ftls%2Fopenssl.cnf     classical   configured
```

## Limits

- One server per image. Several servers, or two OpenSSL configurations that disagree, are another question.
- `hybrid-pq` for a server says that it accepts a hybrid group, not that a given client gets one.
- The verdict compares the class only. What the BOM says about the way out, such as `hybridPqFrom`, is in `facts.json`
  without a verdict.
- For curl and Python the BOM has `defaultKeyExchange`, which is documented as the default of their TLS library. Under a
  classical list in `openssl.cnf` they offer classical groups only and this value says `hybrid-pq`. By the documentation
  that is no error, so it does not count for the exit status. For HAProxy it does count: 13.12.0 states the key
  exchange of these servers nowhere else.
- Nine images install a package from their distribution's repository and get the version of the day. `facts.json` names
  the versions of our run.
- Other programs of an image are not started. Not every one loads `openssl.cnf`.
- HAProxy's own packages, which are built with AWS-LC, and the official `haproxy` image are not in the lab.
- Run on Linux x86_64 only.
- No image is marked open in the manifest: [#5231](https://github.com/cdxgen/cdxgen/issues/5231) has all eleven, and #5232 fixes them.

## Safety and licence

The generator writes a private key into `out/`, which is not in git. It is derived from a public seed and protects
nothing. The servers are reachable on a local port of this machine only, and each container is removed when its server
has answered. To hear a client, the lab listens on a random port of all interfaces for the seconds of one call, reads one
ClientHello and refuses it. Apache-2.0, like the rest of this repository.

An AI agent wrote this lab and asked Anastasia Bobeleva, who maintains this
repository, for decisions and approval along the way.
