"""Turn the JSON output of SSLyze into a findings file.

    python -m planted.adapters.sslyze sslyze.json --case tls-rsa2048 > findings.json

Reads, from the file written by `--json_out`:

  certificate_info   the public key of the first certificate of each chain the
                     server sent: "RSAPublicKey" with a size, "ECPublicKey"
                     with a curve
  supported_groups   the groups the server accepted: elliptic curves,
                     finite-field groups, post-quantum and hybrid groups

Not read: cipher suites and the signature on the certificate. The truth of a
case does not list them yet.

Every finding gets the port as its place, written as the case writes it
(`tcp/8443`).

Status: run on the output of SSLyze 7.0.1, the first release with the
`supported_groups` check.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_GROUP_LISTS = (
    "supported_elliptic_curve_groups",
    "supported_finite_field_dh_groups",
    "supported_post_quantum_groups",
)


def version(output: dict) -> str | None:
    found = output.get("sslyze_version")
    return str(found) if found else None


def _result(scan: dict, command: str) -> dict:
    """The result of one scan command, or {} when it did not complete."""
    return ((scan.get("scan_result") or {}).get(command) or {}).get("result") or {}


def sslyze_to_findings(output: dict, locator: str) -> list[dict]:
    findings: list[dict] = []
    for scan in output.get("server_scan_results", []):
        for deployment in _result(scan, "certificate_info").get("certificate_deployments", []):
            chain = deployment.get("received_certificate_chain") or []
            key = (chain[0].get("public_key") or {}) if chain else {}
            if key.get("algorithm"):
                parameter = key.get("ec_curve_name") or key.get("key_size")
                finding = {"algorithm": str(key["algorithm"])}
                if parameter:
                    finding["parameter"] = str(parameter)
                findings.append({**finding, "locator": locator})
        groups = _result(scan, "supported_groups")
        for name in _GROUP_LISTS:
            findings.extend({"algorithm": str(group), "locator": locator} for group in groups.get(name) or [])
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SSLyze JSON to Planted findings.")
    parser.add_argument("output", type=Path, help="the file written by --json_out")
    parser.add_argument("--case", required=True)
    parser.add_argument("--locator", default="tcp/8443", help="the port, as the case writes it")
    parser.add_argument("--command", help="the command that produced the output")
    args = parser.parse_args(argv)

    output = json.loads(args.output.read_text(encoding="utf-8"))
    doc = {
        "tool": "sslyze",
        "version": version(output) or "unknown",
        "case": args.case,
        "vantages": ["network"],
        "findings": sslyze_to_findings(output, args.locator),
    }
    if args.command:
        doc["command"] = args.command
    json.dump(doc, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
