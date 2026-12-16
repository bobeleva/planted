Part of #291. This takes the second gap described there, PEM indented in YAML or escaped in a JSON or YAML string, and follows the "Embedded PEM in general" point of the proposal in the issue. Base64 values in Secrets, ConfigMaps and kubeconfig files, the first gap, are not decoded yet; that would be a separate change.

## Behavior change

`encoding/pem` needs each BEGIN and END marker to start a line and to end it. Before decoding, `parsePEMToBlocks` now unescapes `\n`, `\r\n`, `\/` and the `\u` escapes of `+` and `/` (System.Text.Json writes `+` as `\u002B`), starts a new line before each BEGIN marker and after each END marker, and removes the indentation of every line. The certificates plugin and the secrets plugin both go through it, so certificates in such files are now recorded, and keys that a Gitleaks rule matches there are described instead of being recorded as generic secrets. PEM written flush left decodes as before, and text without both markers is not touched. Private keys are handled as the issue asks: an embedded key goes through the same code as a key file, so the CBOM gets its type and parameters and no private key material.

The unescaping applies to the whole text, not only inside quoted strings. That is simpler than parsing YAML and JSON, and safe because `encoding/pem` still checks the markers and the base64 of every block. It does widen what is found, which you may want to weigh:

- PEM in string literals in source code is now found. On the Go 1.24 source tree, certificates found go from 34 to 105, all test certificates in 11 files such as `crypto/x509/verify_test.go`. On `/etc`, `/usr/lib/python3` and `/usr/share/ca-certificates` of an Ubuntu 24.04 system the count does not change.
- A file that holds the same PEM in two forms is reported twice. For example, `kubectl get configmap -o yaml` output can hold a certificate in `data` and again, escaped, in the `last-applied-configuration` annotation.
- END and BEGIN markers with no line break between them now decode; before, neither block did.

Not covered: doubly escaped PEM (`\\n`), and PEM written on one line with no line breaks at all.

## Example

The reproduction from #291 with `main` at 1ff4cb2:

```
{"name":"kubernetes-secret-yaml","location":"tls-secret.yaml","type":"unknown"}
```

With this change:

```
{"name":"ECDSA","location":"cert.json","type":null}
{"name":"SHA-256","location":"cert.json","type":null}
{"name":"ECDSA-SHA-256","location":"cert.json","type":null}
{"name":"ECDSA-secp256r1","location":"cert.json","type":null}
{"name":"ECDSA","location":"cert.json","type":"public-key"}
{"name":"app.example.test","location":"cert.json","type":null}
{"name":"ECDSA","location":"string-data.yaml","type":null}
{"name":"SHA-256","location":"string-data.yaml","type":null}
{"name":"ECDSA-SHA-256","location":"string-data.yaml","type":null}
{"name":"ECDSA-secp256r1","location":"string-data.yaml","type":null}
{"name":"ECDSA","location":"string-data.yaml","type":"public-key"}
{"name":"app.example.test","location":"string-data.yaml","type":null}
{"name":"kubernetes-secret-yaml","location":"tls-secret.yaml","type":"unknown"}
```

`tls-secret.yaml` and `kubeconfig` are as before: their values are base64.

## Verification

Run in GitHub Actions on Go 1.26.11 against `main` at 1ff4cb2: https://github.com/bobeleva/planted/actions/runs/49751860608 (the example above: https://github.com/bobeleva/planted/actions/runs/49751860622)

- `go vet ./...`, `go build ./...`, `go test ./...` and the `exhaustive` check from `build.yml` pass.
- New tests: `TestParsePEMToBlocksFindsEmbeddedPEM` in `scanner/pem`, `TestIssue291_EmbeddedPEMCertificates` in the certificates plugin, `TestIssue291_EmbeddedPEMPrivateKeys` in the secrets plugin. With `parsePEMToBlocks` decoding `raw` as before, the embedded cases fail and the flush-left ones pass.
- Images built from `main` and from this branch were run on the nine cases of planted, a ground-truth bench I maintain (https://github.com/bobeleva/planted). They differ only in `k8s-secret-pem`, where the ConfigMap's CA certificate and the Ed25519 key under `stringData` are now reported with their algorithms. With 24 keys and certificates planted into each case, those in indented PEM go from 0 to 21 of 21 reported at their place, and those in JSON strings from 0 to 14 of 14.

## AI use

The change and the tests were written by an AI coding assistant (Claude), which also ran the checks above.
