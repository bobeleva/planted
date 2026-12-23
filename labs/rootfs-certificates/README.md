# Certificates in an image, with and without the trustinspector plugin

A lab for [cdxgen](https://github.com/cdxgen/cdxgen), in the format of its [labs guide](https://github.com/cdxgen/.github/blob/main/labs/README.md).

It asks one question: when cdxgen scans a root file system or a container image, does installing the
trustinspector plugin ever remove a certificate from the CBOM? On cdxgen 13.11.0 it does.

## Run it

```sh
pip install -r requirements.txt
python run.py --image ghcr.io/cdxgen/cdxgen:13.11.0              # a container image, needs docker
python run.py --cdxgen cdxgen                                    # the cdxgen on PATH
python run.py --cdxgen "node /path/to/checkout/bin/cdxgen.js"    # a checkout
```

One command writes the files, proves the answers with the oracle, runs eight scans and prints the comparison. It
takes one to several minutes. Exit status 0 means that no scan lost a certificate to the plugin and none named a
certificate at a file that does not hold it. The scans need no network, no root and no privileged container; `--image` runs them with `--network none`.

It needs Python 3.10 or later, `openssl` and `keytool` (any JDK). The image archives are written by the generator, so
`docker` is needed only for `--image`.

## What is in it

| File | What it is |
| --- | --- |
| `generate.py` | Writes 176 files into `out/tree` and packs the tree as two image archives, one with `WORKDIR /app` and one with none. Fixed seed: every file but the PKCS#12 stores has the same bytes on every run. |
| `manifest.json` | One entry per file: the directory and the form, the certificates it holds by SHA-256 of the DER, what each reader of the oracle found. Follows `case-manifest.schema.json`. |
| `oracle.py` | Reads every file with OpenSSL and with keytool, and compares both with the manifest. |
| `mutants.py` | Spoils ten files on purpose and checks that both readers notice each one. |
| `run.py` | The one command. |
| `results/` | Our runs: the report and the CBOMs as cdxgen wrote them, gzipped. |

The grid is sixteen directories by seven forms: PEM, DER, a PEM bundle of two, PKCS#7, PKCS#12 with the password
`changeit`, and a `kubernetes.io/tls` Secret with the certificate in `data` or in `stringData`. That is 112 files with
128 certificates, each different.

Each directory also holds four controls, 64 in all, where no certificate may be named: a private key, a certificate
request, a text that mentions a certificate, and a `kubernetes.io/tls` Secret whose `tls.crt` is empty. The private key
must be named as a private key, so it also shows that the scan reached the directory.

Each tree is scanned as a directory, with `-t rootfs`, and as an image with and without a `WORKDIR`. Each scan runs
twice: with the plugin the installation brings, and with `TRUSTINSPECTOR_CMD` naming a program that only fails.

## How the answer is known

The manifest says what the generator put into each file. OpenSSL and keytool then read the files and must find exactly
those certificates, compared by SHA-256 of the DER. Neither shares code with cdxgen or its plugin. For the Secrets both rely
on the same step, which opens the manifest with PyYAML and takes out `tls.crt`.

A CBOM is not held to all 128. The documentation says that the reader cdxgen falls back on cannot open PKCS#12, for one.
The expected answer is about the plugin: what is named without it must be named with it.

The oracle was tested too. `mutants.py` found a real blind spot: `keytool -printcert` gives up on a PEM file that starts
with a private key, so it did not see a certificate behind one. The reader now hands it the certificate blocks one by
one, and all ten mutants are noticed by both readers.

## Result on 13.11.0

Certificates named at their file, of 128, on `ghcr.io/cdxgen/cdxgen:13.11.0`
(`sha256:d164c809d84472f0638910200f5d319a32673564c9e49adec9e734e598fe6cd5`, trustinspector 4.6.0, Node.js 26.15.1) on
Linux x86_64, 23 December 2026:

| Scan | Without the plugin | With the plugin | Only without it | Only with it |
| --- | --- | --- | --- | --- |
| directory | 112 | 128 | 0 | 16 |
| `-t rootfs` | 89 | 71 | 34 | 16 |
| `-t docker`, `WORKDIR /app` | 93 | 85 | 24 | 16 |
| `-t docker`, no `WORKDIR` | 109 | 121 | 4 | 16 |

The report by directory and the eight CBOMs are in
[results/2026-12-23-cdxgen-13.11.0](results/2026-12-23-cdxgen-13.11.0/README.md). The npm package 13.11.0 on
Node.js 24.24.0 gives the same counts.

On master at 8ecc66e (23 December 2026) `-t rootfs` also reads `/srv` as an application directory. The counts there are
90 without the plugin and 78 with it; the two image scans are unchanged.

What the plugin adds is the sixteen PKCS#12 stores, which only it can open. What goes missing with it is of two kinds:

- a PEM, bundle or PKCS#7 file in a directory that is neither in the plugin's table nor in the list of application
  directories, such as `/etc/tls`, `/etc/postgresql/ssl` or `/usr/local/app/certs`. The private key and the PKCS#12
  store in the same directory are listed;
- a `kubernetes.io/tls` Secret in `/etc/kubernetes/pki`, `/srv/app/certs` or `/run/secrets/app`.

A scan of the same tree as a directory names all 128. No scan named a certificate at a control or at the wrong file, or
listed one as two components.

In the source, `collectRootfsRepositoryInventory` runs the Node reader with `publicKeysOnly` when the plugin reports the
feature `certificate-parse-issues`
([binary.js](https://github.com/cdxgen/cdxgen/blob/97658f3bcb08156b6acbfad7c152d991f1d40cfe/lib/managers/binary.js#L2178-L2192)).
That skips every certificate and every Secret the Node reader would find, also in places the plugin does not read.

## Limits

- The tree is made by a script. It shows which places are read, not how often real images keep certificates there.
- Every certificate is self-signed, EC P-256 and valid until 2036. Other keys, chains and damaged certificates are not
  the subject; `test/data/cbom-rsa-grid` and `cbom-nonconformant` in cdxgen cover those.
- "Without the plugin" is a plugin that fails. An installation of the npm package without the optional plugin packages
  gave the same result for every file in all four scans.
- The column "Covered by" comes from reading the source of 13.11.0 and holds for `-t rootfs`. It is not part of the
  expected answer.
- Run on Linux x86_64 only.
- Some certificates are named by neither run of an image scan, such as a DER file or a Secret in `/etc/tls`. The report
  counts them, but they are not what this lab is about.
- Secrets inside a `kind: List`, and certificates in `ca.crt`, are not in the grid.
- No case is marked open in the manifest yet, because an open case needs the number of its issue.

## Safety and licence

The generator writes private keys into `out/`, which is not in git. They are derived from a public seed and protect
nothing. The password `changeit` is the JDK default. Apache-2.0, like the rest of this repository.

An AI agent wrote this lab and asked a person for decisions and approval along the way.
