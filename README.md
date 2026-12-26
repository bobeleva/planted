# planted

A ground-truth bench for tools that discover cryptography.

Every tool that inventories cryptography sees part of a system: the files, the
source, the network, the configuration or the binaries. It reports what it
found. It cannot report what it did not see. Planted is a set of small systems
in which the cryptography is known in advance, so a tool's findings can be
compared with the truth instead of with another tool.

Status: v0. Nine cases, three adapters, no published results yet.

## What a case is

Each directory under `cases/` is one small system:

- `case.yaml` is the truth: every planted asset, its algorithm and parameter,
  whether a quantum computer breaks it, and from where it can be seen.
- `Dockerfile` and `build.sh` build the system. Keys are generated while the
  image builds. No key material is stored in this repository.
- `verify.sh` runs inside the built image. In the key, keystore and TLS cases
  it checks that the truth in `case.yaml` is true. In the two code cases it
  runs the program; their files and line numbers are checked by
  `python -m planted.validate`. A case whose truth cannot be checked is not a
  case.

An asset is seen from one or more vantage points:

| Vantage | The tool is given | Example of an asset |
| --- | --- | --- |
| `filesystem` | the built image | a private key in a PEM file or a keystore |
| `source` | a source directory | a call that generates an RSA-2048 key |
| `network` | a listening port | the key-exchange groups a TLS server accepts |
| `config` | a configuration file | `Groups = X25519MLKEM768:X25519` |
| `binary` | a compiled program | an algorithm linked into a stripped binary |

A tool is judged only on what it could have seen from the vantage points it
was given.

## Cases

| Case | What is planted | Seen from |
| --- | --- | --- |
| `tls-rsa2048` | TLS 1.3 server, RSA-2048 certificate, X25519 and P-256 key exchange | filesystem, network |
| `tls-hybrid-mlkem-config` | TLS 1.3 server with X25519MLKEM768 set in `openssl.cnf`, X25519 fallback, P-256 certificate | config, filesystem, network |
| `tls-nginx-hybrid-mlkem` | nginx with X25519MLKEM768 set in `nginx.conf`, X25519 fallback, P-384 certificate | config, filesystem, network |
| `keys-on-disk` | EC P-256 keys in PKCS#8 and SEC1, Ed25519, RSA-4096, a P-256 certificate | filesystem |
| `keystore-java` | PKCS#12 keystore with an RSA-3072 and a P-384 key | filesystem |
| `keystore-jks-jceks` | JKS store with an RSA-2048 key, JCEKS store with a P-256 key, PKCS#12 trust store with a P-384 certificate | filesystem |
| `k8s-secret-pem` | Keys and certificates inside Kubernetes manifests: base64 in a TLS Secret and a kubeconfig, indented PEM in a ConfigMap and in `stringData` | filesystem |
| `code-python` | Python calls for RSA-2048, ECDSA P-256, AES-256-GCM, SHA-256 | source |
| `code-node` | Node.js `node:crypto` calls for RSA-2048, ECDSA P-256, AES-256-GCM, SHA-256 | source |

## Run it

```sh
pip install -r requirements-dev.txt
python -m planted.validate        # manifests agree with the schema and with the files
python -m pytest -q

docker build -t planted/tls-rsa2048 cases/tls-rsa2048
docker run --rm planted/tls-rsa2048 sh /planted/verify.sh
```

CI does the same for every case on every change.

## Score a tool

1. Point the tool at a case's targets, as listed in its `case.yaml`.
2. Bring the tool's output to the findings format, `schema/findings.schema.json`.
   For a CycloneDX CBOM there is an adapter:

   ```sh
   python -m planted.adapters.cyclonedx cbom.json \
     --tool some-scanner --tool-version 1.2.3 \
     --case keys-on-disk --vantage filesystem > findings.json
   ```

   The JSON of testssl.sh (`--jsonfile` or `--jsonfile-pretty`) and of SSLyze
   (`--json_out`) have adapters of their own, for a tool given a port:

   ```sh
   python -m planted.adapters.testssl testssl.json --case tls-rsa2048 > findings.json
   python -m planted.adapters.sslyze sslyze.json --case tls-rsa2048 > findings.json
   ```

3. Score it:

   ```sh
   python -m planted.score findings.json
   ```

Each asset in view comes out as one of five:

- **exact**: the tool reported the family and the parameter (RSA, 2048);
- **found**: the family without the parameter (an EC key with no curve);
- **noticed**: the tool listed something at the asset's place and named no
  algorithm of its family (a key file with no algorithm, a keystore it could
  not open);
- **wrong**: every algorithm the tool named at the asset's place is of a
  family nothing planted there has (RSA-2048 for an Ed25519 key);
- **missed**: nothing of that family and nothing at that place.

Noticed is not a softer word for missed. The tool came to the file and did
not say what it holds; a missed file it never came to. The two call for
different fixes. A port is one place for everything a server shows there: a
tool that reports the certificate on the port and no key-exchange group has
noticed the groups.

The name of a file is not read as an algorithm. A tool that lists
`rsa-4096.pem` as a private key and says nothing else has noticed the key; it
has not found RSA-4096.

A finding is credited only to the asset planted where it says it was seen. A
finding with no location is never credited to a planted asset, and a tool that
reports no locations is listed, not scored: a list of common algorithms read
from no file would otherwise score as well as a tool that read them. Curves are
matched by their whole name, so brainpoolP256r1 and secp256k1 are not P-256. The CA bundle of a base image holds RSA and EC certificates of
its own; they do not count for the planted keys.

`extra` counts findings of a family that is not planted in the case, and
`elsewhere` counts findings at places where nothing is planted. Neither is an
error count: base images carry cryptography of their own.

## What two tools both missed

When two tools have been run on one case, the overlap between what each found
gives an estimate of what neither found (capture-recapture, Chapman's
estimator):

```sh
python -m planted.completeness theia.json cdxgen.json
```

It prints the estimate twice: against the truth of the case, where the error
of the estimate is known, and from the two findings files alone, which is all
there is on a system with no truth. The estimate holds only if the tools miss
independently. Two tools that read the same kinds of file agree with each
other and miss the same things, and the estimate then says that nothing is
left. The first comparison says by how much.

## A system with no truth: seed it

The cases say what a tool misses on systems built for the bench. For a system
nobody wrote a truth for, plant known keys and certificates into a copy of it,
run the tool, and count the seeds it reports:

```sh
python -m planted.seed plant --root copy-of-rootfs --count 40 --rng 7 --manifest seeds.json
# run the tool on copy-of-rootfs, bring its output to findings.json
python -m planted.seed score seeds.json findings.json
```

Half of the seeds go beside key material the system already holds, half into
directories that hold none, and the two rates are reported apart: a tool that
looks only in the usual places finds the first half. Each rate comes with its
95% interval. Every seed is read back after planting, so the truth about the
seeds is checked the way a case's truth is.

The rates are also given by directory, and the result lists every seed with
its place and what the tool did with it. A tool that reads certificates only
in the directories on a list of its own finds every seed inside them and none
outside. The rate over all seeds then says where the seeds fell, and the table
by directory says what the tool does.

The rate says nothing about forms that were not seeded. The forms are in
`planted/seed.py`: PEM and DER keys and certificates, PKCS#12, JKS and JCEKS
stores, base64 in a Kubernetes Secret, indented PEM in a ConfigMap, a PEM key
inside a JSON string. The JKS and JCEKS stores need `keytool`; without it
they are left out and the manifest says so. With ten forms, plant a multiple
of ten: `--count 40` gives four of each.

`python -m scan.run --tool <tool> --seeds 40` does this for every case image.

## Run a tool's image against the cases

```sh
python -m scan.run --tool cbomkit-theia --out out
```

`scan/run.py` builds each case, gives the tool what `case.yaml` lists as a
target (a source directory, or the file system of the built image exported to
a directory), runs the tool's own image by digest and scores the output. Each
tool is run with the command its own documentation gives for a cryptography
inventory. The log shows, for every planted place, the entry the tool wrote
there. The `scan` workflow does this in CI for the tools listed in
`scan/run.py`.

cdxgen is listed twice. `cdxgen` gives an exported file system to
`cbom -t rootfs`, the command its documentation gives for an unpacked image;
that command reads certificates in a documented set of locations and does not
enter a directory such as `/srv/app/keys`. `cdxgen-plain` gives the same file
system to `cbom` with no type, the command the documentation gives for a
source tree. The two rows are to be read together.

A tool that takes a port (`testssl`, `sslyze`) is given the running case
instead. The case is started on a docker network that has no way out, the
tool's image joins that network, and the tool is run with no check selected:
the default run of each, which covers the certificate and the key-exchange
groups. Everything it reports is placed at the port (`tcp/8443`) and scored
against the assets the case lists as seen from the network. No seeds are
planted for these tools: a seed is a file.

`repro/` holds minimal reproductions of single behaviours, one script each,
that need only docker. The `repro` workflow runs them.

## Labs

`labs/` holds larger experiments about one tool, in the format that tool's
authors ask for. `labs/rootfs-certificates` asks whether cdxgen's image scan
names fewer certificates when its trustinspector plugin is installed.
`labs/kubernetes-lists` asks whether cdxgen finds the certificate of a TLS
Secret that is an item of a Kubernetes list. `labs/image-tls-key-exchange`
asks whether cdxgen states the key exchange that the TLS server in a container
image uses. `labs/python-cryptography` asks whether cdxgen names the algorithms
that a Python program uses through the library cryptography. A lab brings its
own generator, oracle, controls and raw results.

## What v0 does not do

- The truth lists public-key algorithms with their parameters, AES and the SHA
  families. It does not yet list cipher suites, signature hashes, protocol
  versions or the algorithms that protect a keystore.
- A finding does not say what kind of asset it is. At a port, a certificate
  key on P-256 and a P-256 key-exchange group would be one finding, counted
  for both. No case plants that pair.
- The CycloneDX adapter is written against the specification and a hand-made
  sample. Real tool outputs are wanted as fixtures.

## Results

`results/` is empty. A result is a findings file plus the command that produced
it, so that anyone can repeat the run. See `results/README.md`.

The cases here are public, and a tool can be tuned to them. A second, private
set of cases is planned for checking published results.

## Contributing

One case, one adapter or one result is one pull request. `CONTRIBUTING.md` says
what a case must contain; `WANTED.md` lists cases and adapters nobody has
written yet.

If you think the truth in a case is wrong, open an issue. The truth is a claim
too, and it is checked the same way.

## Licence

Apache-2.0. Maintained by Anastasia Bobeleva (Rotormachine).
