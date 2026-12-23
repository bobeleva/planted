# TLS Secrets inside a Kubernetes list

A lab for [cdxgen](https://github.com/cdxgen/cdxgen), in the format of its [labs guide](https://github.com/cdxgen/.github/blob/main/labs/README.md).

It asks one question: does cdxgen find the certificate of a `kubernetes.io/tls` Secret when the Secret is an item of a
list? `kubectl get secrets -o yaml` writes such a list. On cdxgen 13.11.0 it does not.

## Run it

```sh
pip install -r requirements.txt
python run.py --image ghcr.io/cdxgen/cdxgen:13.11.0              # a container image, needs docker
python run.py --cdxgen cdxgen                                    # the cdxgen on PATH
python run.py --cdxgen "node /path/to/checkout/bin/cdxgen.js"    # a checkout
```

One command writes the files, proves the answers with the oracle, runs two scans and prints the comparison. It takes
less than a minute, without the time to pull the image. Exit status 0 means that both scans name every certificate where
it is and none where there is none, or that the case is marked open in the manifest.
The scans need no network, no root and no cluster; `--image` runs them with `--network none`.

It needs Python 3.10 or later and `openssl`. If `kubectl` is on PATH, the oracle uses it too.

## What is in it

| File | What it is |
| --- | --- |
| `generate.py` | Writes 70 YAML files into `out/tree`. Fixed seed: every file has the same bytes on every run. |
| `manifest.json` | One entry per file: how it is made, the certificates it holds by SHA-256 of the DER with their Secret and entry, and what each reader of the oracle found. Follows `case-manifest.schema.json`. |
| `oracle.py` | Reads every file with PyYAML and with kubectl, gives the certificates to OpenSSL, and compares with the manifest. |
| `mutants.py` | Spoils ten files on purpose and checks that each reader notices each one. |
| `run.py` | The one command. |
| `cluster.sh` | Separate, because it starts a cluster: saves real Secrets with `kubectl` and scans them. |
| `results/` | Our runs: the report and the CBOMs as cdxgen wrote them, gzipped. |

The grid is seven ways to put Secrets into a file, by four kinds of Secret, by two ways to write the file:

- one Secret; two Secrets separated by `---`; a `List` with one Secret; a `List` with other objects between two
  Secrets; a `List` after another document; a `SecretList` whose items have their kind, and one whose items do not;
- `tls.crt` in `data`; `tls.crt` in `stringData`; `tls.crt` and `ca.crt`; and a Secret with the annotation that
  `kubectl apply` leaves, which holds a copy of the whole Secret, so the certificate is there twice and must be
  named once;
- block YAML as kubectl prints it, and JSON text in a `.yaml` file.

That is 56 files with 120 certificates, each different: 30 in Secrets of their own and 90 in lists.

The 14 controls hold no certificate: a TLS Secret with an empty `tls.crt`, one with a certificate request in it, and a
ConfigMap whose text mentions the Secret type and a certificate, each on its own and in a list; and a list whose `items`
is null. The eight controls in lists cannot fail as long as cdxgen reads nothing in a list. They become a test once it
does. Every TLS Secret also has a `tls.key`, and none of these keys may be readable in the CBOM.

Each tree is scanned as a directory and with `-t rootfs`. The rootfs scan runs with `TRUSTINSPECTOR_CMD=/bin/false`,
because with its plugin cdxgen 13.11.0 does not read Secrets in `/srv`, where the lab puts them, in a rootfs scan
([cdxgen #5138](https://github.com/cdxgen/cdxgen/issues/5138)).

## How the answer is known

The manifest says what the generator put into each file. Two readers then take the Secrets out. One is PyYAML with a few
lines that open a list. The other is kubectl: `kubectl annotate --local` reads a file, takes lists apart and prints the
objects, without a cluster. OpenSSL reads the certificates. Both must find exactly those of the manifest, in the same
Secret and entry. The generator writes its YAML without a library, so it shares no code with a reader.

`mutants.py` spoils ten files (another certificate in a list item, an item dropped, retyped, renamed or of another kind,
a control that gets a certificate, and others). Every reader notices all ten.

## Result on 13.11.0

Certificates named at their file, on `ghcr.io/cdxgen/cdxgen:13.11.0`
(`sha256:d164c809d84472f0638910200f5d319a32673564c9e49adec9e734e598fe6cd5`, Node.js 26.15.1), Linux x86_64,
23 December 2026. Both scans gave the same counts:

| What the file is | Named |
| --- | --- |
| one Secret, nothing around it | 10 of 10 |
| two Secrets, separated by `---` | 20 of 20 |
| `kind: List` with one Secret | 0 of 10 |
| `kind: List` with a ConfigMap, a Secret, an Opaque Secret and a second Secret | 0 of 20 |
| a ConfigMap, then `---`, then a `kind: List` with two Secrets | 0 of 20 |
| `kind: SecretList`, each item with its own kind | 0 of 20 |
| `kind: SecretList`, items without kind, as the API server returns them | 0 of 20 |

Nothing is named at a control, twice, or with a wrong Secret or entry, and no private key can be read in a CBOM. The
report, the two CBOMs and what the oracle and the mutants printed are in
[results/2026-12-23-cdxgen-13.11.0](results/2026-12-23-cdxgen-13.11.0/README.md). The npm
package 13.11.0 on Node.js 24.24.0 and master at 8ecc66e (23 December 2026) give the same counts.

A new kind cluster with Kubernetes 1.37.0 and two TLS Secrets gives the same picture
([output](results/2026-12-23-cdxgen-13.11.0/cluster.txt)): saved one by one, both certificates are named; saved with
`kubectl get secrets -o yaml`, neither is.

In the source, `kubernetesTlsSecretRecords`
([certificates.js](https://github.com/cdxgen/cdxgen/blob/97658f3bcb08156b6acbfad7c152d991f1d40cfe/lib/inventory/certificates.js#L2541-L2557))
looks at each YAML document and skips it unless its kind is `Secret`. The reader of workloads in the same version does
take a `List` apart: `flattenWorkloadDocuments`
([parsers-misc.js](https://github.com/cdxgen/cdxgen/blob/97658f3bcb08156b6acbfad7c152d991f1d40cfe/lib/ecosystems/parsers-misc.js#L2324-L2339)).

## Limits

- The files are made by a script. `cluster.sh` shows that one version of Kubernetes writes a `List` whose items have
  their kind and a `SecretList` whose items do not. The `SecretList` whose items have their kind is constructed.
- Only `.yaml` files. cdxgen reads Secrets from `.yaml` and `.yml` and not from `.json`, in a list or not. That is
  another question.
- Only the type `kubernetes.io/tls`, the one the documentation names. Certificates in ConfigMaps, Opaque Secrets and
  kubeconfig files are not the subject.
- A `List` inside a `List` is not in the grid.
- Every certificate is self-signed, EC P-256 and valid until 2036.
- Run on Linux x86_64 only.
- No case is marked open in the manifest yet, because an open case needs the number of its issue.

## Safety and licence

The generator writes private keys into `out/`, which is not in git. They are derived from a public seed and protect
nothing. Apache-2.0, like the rest of this repository.

An AI agent wrote this lab and asked a person for decisions and approval along the way.
