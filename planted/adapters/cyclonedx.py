"""Turn a CycloneDX CBOM into a findings file.

    python -m planted.adapters.cyclonedx cbom.json \
        --tool cbomkit-theia --tool-version 1.2.3 \
        --case keys-on-disk --vantage filesystem > findings.json

Reads components of type "cryptographic-asset" (CycloneDX 1.6 and later).
An algorithm component gives its name, parameterSetIdentifier and curve
(`ellipticCurve` in 1.7, `curve` in 1.6). Key material and certificates are
followed through their references to the algorithm they belong to.

An algorithm component that names no place and is referred to by a key or a
certificate is not a finding of its own: it is counted through the component
that refers to it, at that component's place. Otherwise "RSA", listed once
because the CA bundle holds RSA certificates, would count for every RSA key
planted anywhere in the image.

Status: run on the output of cbomkit-theia 1.3.0 and cdxgen 13.9.0. Real
outputs are wanted as test fixtures.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Iterator

VANTAGES = ("filesystem", "source", "network", "config", "binary")


def _walk(components: list[dict]) -> Iterator[dict]:
    for component in components or []:
        yield component
        yield from _walk(component.get("components", []))


def _locators(component: dict) -> list[str]:
    """Every place the tool says it saw this component, as `path` or `path:line`."""
    occurrences = (component.get("evidence") or {}).get("occurrences") or []
    locators: list[str] = []
    for occurrence in occurrences:
        location = occurrence.get("location")
        if location:
            line = occurrence.get("line")
            locators.append(f"{location}:{line}" if line else location)
    return locators


def _algorithm_finding(component: dict) -> dict:
    properties = (component.get("cryptoProperties") or {}).get("algorithmProperties") or {}
    parts = [properties.get("parameterSetIdentifier"), properties.get("ellipticCurve") or properties.get("curve")]
    parameter = " ".join(str(p) for p in parts if p)
    finding = {"algorithm": component.get("name", "")}
    if parameter:
        finding["parameter"] = parameter
    return finding


def _references(node: object, key: str = "") -> Iterator[str]:
    """Every bom-ref that a cryptoProperties block points at (algorithmRef, subjectPublicKeyRef, ...)."""
    if isinstance(node, dict):
        for name, value in node.items():
            yield from _references(value, name)
    elif isinstance(node, list):
        for value in node:
            yield from _references(value, key)
    elif isinstance(node, str) and (key.endswith("Ref") or key.endswith("Refs")):
        yield node


def cbom_to_findings(cbom: dict) -> list[dict]:
    components = list(_walk(cbom.get("components", [])))
    by_ref = {c["bom-ref"]: c for c in components if "bom-ref" in c}
    referred_to = {ref for c in components for ref in _references(c.get("cryptoProperties") or {})}
    findings: list[dict] = []

    for component in components:
        if component.get("type") != "cryptographic-asset":
            continue
        crypto = component.get("cryptoProperties") or {}
        asset_type = crypto.get("assetType")
        finding: dict | None = None

        if asset_type == "algorithm":
            finding = _algorithm_finding(component)
        elif asset_type == "related-crypto-material":
            material = crypto.get("relatedCryptoMaterialProperties") or {}
            algorithm = by_ref.get(material.get("algorithmRef"))
            finding = _algorithm_finding(algorithm) if algorithm else {"algorithm": component.get("name", "")}
            if "parameter" not in finding and material.get("size"):
                finding["parameter"] = str(material["size"])
        elif asset_type == "certificate":
            certificate = crypto.get("certificateProperties") or {}
            key = by_ref.get(certificate.get("subjectPublicKeyRef"))
            if key:
                material = (key.get("cryptoProperties") or {}).get("relatedCryptoMaterialProperties") or {}
                algorithm = by_ref.get(material.get("algorithmRef"))
                finding = _algorithm_finding(algorithm) if algorithm else {"algorithm": key.get("name", "")}
                if "parameter" not in finding and material.get("size"):
                    finding["parameter"] = str(material["size"])

        if finding and finding["algorithm"]:
            # One finding per place: where a key was seen decides which planted key it is.
            locators = _locators(component)
            if not locators and asset_type == "algorithm" and component.get("bom-ref") in referred_to:
                continue
            if not locators:
                findings.append(finding)
            for locator in locators:
                findings.append({**finding, "locator": locator})
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CycloneDX CBOM to Planted findings.")
    parser.add_argument("cbom", type=Path)
    parser.add_argument("--tool", required=True)
    parser.add_argument("--tool-version", required=True)
    parser.add_argument("--case", required=True)
    parser.add_argument("--vantage", action="append", required=True, choices=VANTAGES,
                        help="what the tool was given to look at; repeat for several")
    parser.add_argument("--command", help="the command that produced the CBOM")
    args = parser.parse_args(argv)

    cbom = json.loads(args.cbom.read_text(encoding="utf-8"))
    doc = {
        "tool": args.tool,
        "version": args.tool_version,
        "case": args.case,
        "vantages": sorted(set(args.vantage)),
        "findings": cbom_to_findings(cbom),
    }
    if args.command:
        doc["command"] = args.command
    json.dump(doc, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
