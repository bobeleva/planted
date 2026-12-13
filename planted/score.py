"""Compare what a tool found with what was planted.

    python -m planted.score findings.json [more.json ...]

For each case the tool is judged only on assets it could have seen from the
vantage points it was given. Each of those assets is:

  exact   the tool reported the family and the parameter (RSA, 2048)
  found   the tool reported the family but not the parameter (RSA)
  missed  the tool reported nothing of that family

"extra" counts findings that match nothing planted in the case. It is not an
error count: base images carry cryptography of their own, and v0 of the truth
does not list cipher suites or signature hashes.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

from .cases import CASES_DIR, SCHEMA_DIR, load_case
from .normalize import normalize


def score(case: dict, findings_doc: dict) -> dict:
    vantages = set(findings_doc["vantages"])
    reported: list[tuple[str | None, str | None]] = [
        normalize(f["algorithm"], f.get("parameter")) for f in findings_doc["findings"]
    ]
    unrecognised = sum(1 for family, _ in reported if family is None)
    recognised = [(family, parameter) for family, parameter in reported if family is not None]

    in_view = [a for a in case["assets"] if any(s["vantage"] in vantages for s in a["seen_from"])]
    exact, found, missed = [], [], []
    for asset in in_view:
        key = (asset["algorithm"], asset.get("parameter"))
        if key in recognised:
            exact.append(asset["id"])
        elif any(family == asset["algorithm"] for family, _ in recognised):
            found.append(asset["id"])
        else:
            missed.append(asset["id"])

    planted_families = {a["algorithm"] for a in case["assets"]}
    extra = sum(1 for family, _ in recognised if family not in planted_families)

    return {
        "tool": findings_doc["tool"],
        "version": findings_doc["version"],
        "case": case["id"],
        "vantages": sorted(vantages),
        "in_view": len(in_view),
        "exact": exact,
        "found": found,
        "missed": missed,
        "missed_quantum_vulnerable": [
            a["id"] for a in in_view if a["id"] in missed and a["quantum_vulnerable"]
        ],
        "extra": extra,
        "unrecognised": unrecognised,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score findings against the planted truth.")
    parser.add_argument("findings", nargs="+", type=Path, help="findings files (schema/findings.schema.json)")
    parser.add_argument("--cases", type=Path, default=CASES_DIR, help="directory holding the cases")
    args = parser.parse_args(argv)

    schema = json.loads((SCHEMA_DIR / "findings.schema.json").read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)

    results = []
    for path in args.findings:
        doc = json.loads(path.read_text(encoding="utf-8"))
        errors = [e.message for e in validator.iter_errors(doc)]
        if errors:
            print(f"{path}: not a findings file: {'; '.join(errors)}", file=sys.stderr)
            return 2
        results.append(score(load_case(doc["case"], args.cases), doc))

    json.dump(results, sys.stdout, indent=2)
    print()
    for r in results:
        print(
            f"{r['tool']} {r['version']} on {r['case']}: "
            f"{len(r['exact'])} exact, {len(r['found'])} found, {len(r['missed'])} missed "
            f"of {r['in_view']} in view; {r['extra']} extra",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
