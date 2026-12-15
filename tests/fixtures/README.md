# Fixtures

`sample.cbom.json` is hand-made, against the CycloneDX specification.

The four files named after a tool are that tool's own output, not edited by
hand. Each was produced on 15 December 2026 by running a case's `build.sh` and
`serve.sh` on a workstation and pointing the tool at the port:

| File | Tool | Server |
| --- | --- | --- |
| `testssl-3.2.5.tls-rsa2048.json` | testssl.sh 3.2.5, `--jsonfile-pretty` | `tls-rsa2048`, OpenSSL 3.0.13 |
| `testssl-3.2.5.tls-hybrid-mlkem-config.json` | testssl.sh 3.2.5, `--jsonfile-pretty` | `tls-hybrid-mlkem-config`, OpenSSL 3.5.4 |
| `sslyze-7.0.1.tls-rsa2048.json` | SSLyze 7.0.1, `--json_out` | `tls-rsa2048`, OpenSSL 3.0.13 |
| `sslyze-7.0.1.tls-hybrid-mlkem-config.json` | SSLyze 7.0.1, `--json_out` | `tls-hybrid-mlkem-config`, OpenSSL 3.5.4 |

The SSLyze files are cut: of the results of a default run they keep
`certificate_info` and `supported_groups`, the two the adapter reads. The rest
(cipher suites by protocol version, Heartbleed, ROBOT and so on) was about 150 kB a
file and is left out. Nothing inside the two kept results is changed.

The servers ran outside docker, on ports 18443 and 18444. The `scan` workflow
runs the same tools against the case images.
