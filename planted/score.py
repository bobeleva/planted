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
    relative paths, and paths with a line number (`app.py:11`). For a file that
    holds several things a tool may also name the entry: cdxgen writes
    `tls-secret.yaml#data.tls.crt`. Where the truth names the entry too, the two
    must be the same one; where only one side names it, the file decides.
    """
    path, _, entry = re.sub(r":\d+$", "", reported.strip()).lstrip("./").partition("#")
    planted_path, _, planted_entry = planted.strip().lstrip("/").partition("#")
    if entry and planted_entry and entry != planted_entry:
        return False
    return path == planted_path or path.endswith("/" + planted_path)


def score(case: dict, findings_doc: dict) -> dict:
    """Compare what a tool reported with what is planted in the case.

    A finding is credited only to the asset planted where it says it was seen.
    A finding with no place is credited to nothing: a list of common algorithms
    with no places would otherwise score as well as a tool that read the files.
    A tool that gives no place for any finding is listed, not scored (`placed`
    is false).

    An asset is noticed when the tool wrote an entry at its place that names no
    algorithm it recognises: it read the directory and listed the file, and did
    not say what the file holds. It is wrong when every algorithm the tool named
    at its place is of a family nothing planted there has: that is an error,
    not a softer miss. Where several assets share a place (a port, a source
    file), a family planted there names one of them, so the rest are noticed.
    """
    vantages = set(findings_doc["vantages"])
    reported = []
    for finding in findings_doc["findings"]:
        family, parameter = normalize(finding["algorithm"], finding.get("parameter"))
        reported.append((family, parameter, finding.get("locator")))
    unrecognised = sum(1 for family, _, _ in reported if family is None)
    recognised = [r for r in reported if r[0] is not None]
    placed = any(locator for _, _, locator in recognised) or not recognised

    in_view = [a for a in case["assets"] if any(s["vantage"] in vantages for s in a["seen_from"])]
    planted_places = [
        s["locator"] for a in in_view for s in a["seen_from"] if s["vantage"] in vantages and s.get("locator")
    ]
    def families_at(reported_place):
        """The families planted where the tool points: at a port, a certificate key and a key-exchange group share one."""
        return {a["algorithm"] for a in in_view for s in a["seen_from"]
                if s["vantage"] in vantages and s.get("locator") and _same_place(reported_place, s["locator"])}

    exact, found, noticed, wrong, missed = [], [], [], [], []
    for asset in in_view:
        places = [s["locator"] for s in asset["seen_from"] if s["vantage"] in vantages and s.get("locator")]
        here = [
            (family, parameter, locator)
            for family, parameter, locator in recognised
            if locator and any(_same_place(locator, place) for place in places)
        ]
        key = (asset["algorithm"], asset.get("parameter"))
        if any((family, parameter) == key for family, parameter, _ in here):
            exact.append(asset["id"])
        elif any(family == asset["algorithm"] for family, _, _ in here):
            found.append(asset["id"])
        elif here and all(family not in families_at(locator) for family, _, locator in here):
            wrong.append(asset["id"])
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
        "placed": placed,
        "in_view": len(in_view),
        "exact": exact,
        "found": found,
        "noticed": noticed,
        "wrong": wrong,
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
