"""Compare what a tool found with what was planted.

    python -m planted.score findings.json [more.json ...]

For each case the tool is judged only on assets it could have seen from the
vantage points it was given. Each of those assets is:

  exact    the tool reported the family and the parameter (RSA, 2048)
  found    the tool reported the family but not the parameter (RSA)
  noticed  the tool listed something at the asset's place and named no
           algorithm of its family: a key file with no algorithm, a keystore
           it could not open
  missed   the tool reported nothing of that family and nothing at that place

A finding that says where it was seen is credited only to the asset planted at
that place.

"extra" counts findings of a family that is not planted in the case, and
"elsewhere" counts findings at places where nothing is planted. Neither is an
error count: base images carry cryptography of their own, and v0 of the truth
does not list cipher suites or signature hashes.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

from .cases import CASES_DIR, SCHEMA_DIR, load_case
from .normalize import normalize


def _same_place(reported: str, planted: str) -> bool:
    """Is the path a tool reported the path of a planted asset?

    Tools report paths under their own mount point (`/scan/etc/tls/server.key`),
    relative paths, and paths with a line number (`app.py:11`).
    """
    reported = re.sub(r":\d+$", "", reported.strip()).lstrip("./")
    planted = planted.strip().lstrip("/")
    return reported == planted or reported.endswith("/" + planted)


def score(case: dict, findings_doc: dict) -> dict:
    """Compare what a tool reported with what is planted in the case.

    A finding that says where it was seen is credited only to the asset planted
    there. A finding with no place is credited to a planted asset of its family
    only when the tool gave no place for anything: a tool that says where it
    saw 161 keys and lists "SHA256-RSA" with no place did not see an RSA key at
    the planted path.

    An asset is noticed when the tool wrote an entry at its place that names no
    algorithm of the asset's family. The tool read the directory and listed the
    file; it did not say what the file holds. That is not a miss of the same
    kind as a file the tool never came to.
    """
    vantages = set(findings_doc["vantages"])
    reported = []
    for finding in findings_doc["findings"]:
        family, parameter = normalize(finding["algorithm"], finding.get("parameter"))
        reported.append((family, parameter, finding.get("locator")))
    unrecognised = sum(1 for family, _, _ in reported if family is None)
    recognised = [r for r in reported if r[0] is not None]
    unplaced = [(family, parameter) for family, parameter, locator in recognised if not locator]
    if any(locator for _, _, locator in recognised):
        unplaced = []

    in_view = [a for a in case["assets"] if any(s["vantage"] in vantages for s in a["seen_from"])]
    planted_places = [
        s["locator"] for a in in_view for s in a["seen_from"] if s["vantage"] in vantages and s.get("locator")
    ]
    exact, found, noticed, missed = [], [], [], []
    for asset in in_view:
        places = [s["locator"] for s in asset["seen_from"] if s["vantage"] in vantages and s.get("locator")]
        here = [
            (family, parameter)
            for family, parameter, locator in recognised
            if locator and any(_same_place(locator, place) for place in places)
        ]
        candidates = here or unplaced
        key = (asset["algorithm"], asset.get("parameter"))
        if key in candidates:
            exact.append(asset["id"])
        elif any(family == asset["algorithm"] for family, _ in candidates):
            found.append(asset["id"])
        elif any(locator and any(_same_place(locator, place) for place in places) for _, _, locator in reported):
            noticed.append(asset["id"])
        else:
            missed.append(asset["id"])

    planted_families = {a["algorithm"] for a in case["assets"]}
    extra = sum(1 for family, _, _ in recognised if family not in planted_families)
    elsewhere = sum(
        1
        for _, _, locator in recognised
        if locator and not any(_same_place(locator, place) for place in planted_places)
    )

    return {
        "tool": findings_doc["tool"],
        "version": findings_doc["version"],
        "case": case["id"],
        "vantages": sorted(vantages),
        "in_view": len(in_view),
        "exact": exact,
        "found": found,
        "noticed": noticed,
        "missed": missed,
        "missed_quantum_vulnerable": [
            a["id"] for a in in_view if a["id"] in missed and a["quantum_vulnerable"]
        ],
        "extra": extra,
        "elsewhere": elsewhere,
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
            f"{len(r['exact'])} exact, {len(r['found'])} found, {len(r['noticed'])} noticed, "
            f"{len(r['missed'])} missed "
            f"of {r['in_view']} in view; {r['extra']} extra",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
