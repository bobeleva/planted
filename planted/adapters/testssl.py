"""Turn the JSON output of testssl.sh into a findings file.

    python -m planted.adapters.testssl testssl.json --case tls-rsa2048 > findings.json

Reads what testssl.sh says about public-key cryptography on the port:

  cert_keySize      the key of the server certificate: "RSA 2048 bits (exponent
                    is 65537)", "EC 256 bits (curve P-256)"
  FS_ECDHE_curves   the elliptic-curve groups the server accepts: "prime256v1 X25519"
  FS_KEMs           the post-quantum and hybrid groups: "X25519MLKEM768"
  DH_groups         a finite-field group, when the server names one

Both JSON forms are read: `--jsonfile` (a flat list) and `--jsonfile-pretty`
(sections under `scanResult`, with the version of testssl.sh at the top).

Not read: cipher suites, signature algorithms and protocol versions. The truth
of a case does not list them yet, and a signature algorithm is not the key of
the certificate: "SHA256 with RSA" on a certificate with an EC key would
otherwise count as an RSA key.

Every finding gets the port as its place, written as the case writes it
(`tcp/8443`).

Status: run on the output of testssl.sh 3.2.5.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Iterator

_GROUP_LISTS = ("FS_ECDHE_curves", "FS_KEMs", "DH_groups")
_NOTHING = re.compile(r"^(no |not |none|--$)", re.IGNORECASE)


def entries(output: dict | list) -> Iterator[dict]:
    """Every {id, severity, finding} entry, from either JSON form."""
    if isinstance(output, list):
        yield from (e for e in output if isinstance(e, dict))
        return
    for host in output.get("scanResult", []):
        if not isinstance(host, dict):
            continue
        for section in host.values():
            if isinstance(section, list):
                yield from (e for e in section if isinstance(e, dict))


def version(output: dict | list) -> str | None:
    """The version of testssl.sh, which only the pretty form carries."""
    if isinstance(output, dict) and output.get("version"):
        return str(output["version"]).strip()
    return None


def _key(text: str) -> dict | None:
    """ "EC 256 bits (curve P-256)" -> EC, P-256; "RSA 2048 bits (...)" -> RSA, 2048."""
    match = re.match(r"\s*([A-Za-z0-9-]+)\s+(\d+)\s+bits", text)
    if not match:
        return None
    curve = re.search(r"\(curve\s+([^)\s]+)\)", text)
    return {"algorithm": match.group(1), "parameter": curve.group(1) if curve else match.group(2)}


def testssl_to_findings(output: dict | list, locator: str) -> list[dict]:
    findings: list[dict] = []
    for entry in entries(output):
        name = str(entry.get("id", ""))
        text = str(entry.get("finding", "")).strip()
        if name.split(" ")[0] == "cert_keySize":
            key = _key(text)
            if key:
                findings.append({**key, "locator": locator})
        elif name in _GROUP_LISTS and text and not _NOTHING.match(text):
            findings.extend({"algorithm": group, "locator": locator} for group in text.split())
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="testssl.sh JSON to Planted findings.")
    parser.add_argument("output", type=Path, help="the file written by --jsonfile or --jsonfile-pretty")
    parser.add_argument("--case", required=True)
    parser.add_argument("--locator", default="tcp/8443", help="the port, as the case writes it")
    parser.add_argument("--tool-version", help="needed for the flat form, which does not carry it")
    parser.add_argument("--command", help="the command that produced the output")
    args = parser.parse_args(argv)

    output = json.loads(args.output.read_text(encoding="utf-8"))
    found_version = args.tool_version or version(output)
    if not found_version:
        parser.error("the output does not say which testssl.sh wrote it; give --tool-version")
    doc = {
        "tool": "testssl.sh",
        "version": found_version,
        "case": args.case,
        "vantages": ["network"],
        "findings": testssl_to_findings(output, args.locator),
    }
    if args.command:
        doc["command"] = args.command
    json.dump(doc, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
