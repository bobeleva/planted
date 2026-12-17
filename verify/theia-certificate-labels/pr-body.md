Fixes #292, following the proposal in the issue. The trust settings of a trusted certificate are not recorded: the issue lists that as optional, and I kept this change to what gets parsed. If you want them in the CBOM, let me know where (`additionalContext` or a `theia:` property) and I will follow up.

## Behavior change

- `X509 CERTIFICATE` blocks are read like `CERTIFICATE` blocks.
- `TRUSTED CERTIFICATE` blocks: the first DER element of the block is parsed as the certificate (`asn1.Unmarshal` into an `asn1.RawValue`, as proposed), and the `X509_AUX` structure after it is ignored. A block whose first element cannot be read logs `Skipping PEM certificate block`, like any other rejected block.
- Both labels are found in files with a certificate extension and in files without one.
- A file with a certificate extension that holds PEM blocks but no certificate block, such as a private key in `key.pem` or a request in `req.crt`, is no longer parsed as binary DER, so it no longer logs `x509: malformed certificate`; it leaves a debug line (`No certificate blocks in PEM file`) instead. The DER fallback runs only when the file has no PEM blocks at all. One consequence: a `.pem` file with a block under a label this plugin does not read, `PKCS7` for example, was not read before and is not read now, and it no longer leaves a warning, only that debug line.

On images that ship OpenSSL's trusted bundle the certificate count goes up: as the issue notes, the plain PEM bundles hold most of the same roots, and nothing deduplicates them yet (the ubi9 numbers are below). #268 and #269 cover trust-store detection and deduplication.

## Example

The reproduction from #292, with two files added: `key-only.pem` (the private key) and `request-only.crt` (a certificate request). The blocks below show the warnings without their timestamps and the certificates as name and location; the general "No BOM provided" warning, which both builds print, is left out. With `main` at 1ff4cb2:

```
level=warning msg="Skipping certificate file" error="x509: malformed certificate" path=ca-bundle.trust.crt
level=warning msg="Skipping certificate file" error="x509: malformed certificate" path=key-only.pem
level=warning msg="Skipping certificate file" error="x509: malformed certificate" path=legacy-label.pem
level=warning msg="Skipping certificate file" error="x509: malformed certificate" path=request-only.crt
certificates: 0
```

With this change there are no warnings:

```
{"name":"Example Root","location":"ca-bundle.trust.crt"}
{"name":"Example Root","location":"legacy-label.pem"}
{"name":"Example Root","location":"trusted-roots"}
certificates: 3
```

`/etc/pki/ca-trust/extracted/openssl/ca-bundle.trust.crt` from `registry.access.redhat.com/ubi9/ubi-minimal` (`sha256:cdad2bb34938…`) holds 398 `TRUSTED CERTIFICATE` blocks. `main` reports no certificate from it and the warning above; this branch reports 398 and no warning about the file. Scanned together with the image's three plain PEM bundles (`tls-ca-bundle.pem`, `email-ca-bundle.pem`, `objsign-ca-bundle.pem`), the count goes from 506 to 904.

## Verification

Run in GitHub Actions on Go 1.26.11 with OpenSSL 3.5.5, against `main` at 1ff4cb2: https://github.com/bobeleva/planted/actions/runs/49995097105

- `go vet ./...`, `go build ./...`, `go test ./...` and the `exhaustive` check from `build.yml` pass.
- New test: `TestIssue292_CertificatePEMLabels` in the certificates plugin, thirteen cases. With `pem.go` and `certificates.go` as on `main`, eleven fail (the two labels, and files without a certificate block), and the two that pin unchanged behavior pass (binary DER in a `.crt`; an unreadable `.crt`, which still warns). The trust settings in the test are built by hand; the example above uses certificates written by `openssl x509 -trustout`.
- No regression outside these labels on planted, a ground-truth bench I maintain (https://github.com/bobeleva/planted): on its seven scenarios that apply to theia, images built from `main` and from this branch score the same (which planted assets are found, noticed or missed, and how many other components are reported).

## AI use

The change, the test and this description were written by an AI coding assistant (Claude), which also ran the checks above.
