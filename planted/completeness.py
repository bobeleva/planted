"""Estimate what two tools missed together.

    python -m planted.completeness a.findings.json b.findings.json

Two tools that look at the same target are two inspections of it. From what
each one saw and what both saw, a capture-recapture estimate (Chapman's form of
Lincoln-Petersen) says how many assets there are in all, and so how many
neither tool reported.

The estimate rests on one assumption: the tools miss independently. Tools that
share a parser, or that both skip password-protected stores, miss the same
assets, and then the estimate is too low. It is a floor that can be argued
about, not a count.

On a planted case the truth is known, so the error of the estimate can be
measured. `on_case` reports the estimate next to the truth; `on_findings`
gives the estimate alone, for a target nobody has labelled.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

from .cases import CASES_DIR, SCHEMA_DIR, load_case
from .normalize import normalize
from .score import score


def chapman(first: int, second: int, both: int) -> dict:
    """Estimate a population from two inspections of it.

    `first` and `second` are how many assets each inspection saw, `both` how
    many were seen by the two of them. The estimate is never below the number
    of distinct assets seen. With no overlap at all there is nothing to
    estimate from: the result says so instead of giving a number.
    """
    if min(first, second, both) < 0 or both > min(first, second):
        raise ValueError(f"impossible counts: first={first}, second={second}, both={both}")
    seen = first + second - both
    result = {"first": first, "second": second, "both": both, "seen": seen}
    if both == 0:
        return {**result, "estimable": False, "total": None, "unseen": None, "interval": None}
    total = (first + 1) * (second + 1) / (both + 1) - 1
    variance = (first + 1) * (second + 1) * (first - both) * (second - both) / ((both + 1) ** 2 * (both + 2))
    spread = 1.96 * math.sqrt(variance)
    total = max(total, seen)
    return {
        **result,
        "estimable": True,
        "total": round(total, 2),
        "unseen": round(total - seen, 2),
        "interval": [round(max(seen, total - spread), 2), round(total + spread, 2)],
    }


def on_case(case: dict, findings_a: dict, findings_b: dict) -> dict:
    """The estimate for a planted case, next to the truth.

    Only assets that both tools could have seen from their vantage points are
    counted. An asset is seen by a tool when the scorer calls it exact or found.
    """
    shared = set(findings_a["vantages"]) & set(findings_b["vantages"])
    in_view = {a["id"] for a in case["assets"] if any(s["vantage"] in shared for s in a["seen_from"])}

    def seen(findings: dict) -> set[str]:
        result = score(case, findings)
        return (set(result["exact"]) | set(result["found"])) & in_view

    seen_a, seen_b = seen(findings_a), seen(findings_b)
    estimate = chapman(len(seen_a), len(seen_b), len(seen_a & seen_b))
    truth = len(in_view)
    return {
        "case": case["id"],
        "tools": [_label(findings_a), _label(findings_b)],
        "vantages": sorted(shared),
        **estimate,
        "truth": truth,
        "truly_unseen": sorted(in_view - seen_a - seen_b),
        "error": None if estimate["total"] is None else round(estimate["total"] - truth, 2),
    }


def on_findings(findings_a: dict, findings_b: dict) -> dict:
    """The estimate for a target with no truth, from what the tools reported.

    An asset here is a family at a place. Findings with no place, and findings
    the normalizer does not recognise, cannot be matched between tools and are
    left out; the result says how many.
    """
    placed_a, left_out_a = _placed(findings_a)
    placed_b, left_out_b = _placed(findings_b)
    unmatched_b = list(placed_b)
    both = 0
    for family, place in placed_a:
        for other in unmatched_b:
            if other[0] == family and _same_file(place, other[1]):
                unmatched_b.remove(other)
                both += 1
                break
    return {
        "tools": [_label(findings_a), _label(findings_b)],
        **chapman(len(placed_a), len(placed_b), both),
        "left_out": [left_out_a, left_out_b],
    }


def _label(findings: dict) -> str:
    return f"{findings['tool']} {findings['version']}"


def _placed(findings: dict) -> tuple[list[tuple[str, str]], int]:
    placed: set[tuple[str, str]] = set()
    left_out = 0
    for finding in findings["findings"]:
        family, _ = normalize(finding["algorithm"], finding.get("parameter"))
        locator = finding.get("locator")
        if family is None or not locator:
            left_out += 1
            continue
        placed.add((family, re.sub(r":\d+$", "", locator.strip()).lstrip("./")))
    return sorted(placed), left_out


def _same_file(one: str, other: str) -> bool:
    """Tools report a path under their own mount point, so compare by suffix."""
    return one == other or one.endswith("/" + other) or other.endswith("/" + one)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Estimate what two tools missed together.")
    parser.add_argument("first", type=Path, help="findings of one tool (schema/findings.schema.json)")
    parser.add_argument("second", type=Path, help="findings of another tool for the same case")
    parser.add_argument("--cases", type=Path, default=CASES_DIR, help="directory holding the cases")
    args = parser.parse_args(argv)

    schema = json.loads((SCHEMA_DIR / "findings.schema.json").read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    docs = []
    for path in (args.first, args.second):
        doc = json.loads(path.read_text(encoding="utf-8"))
        errors = [e.message for e in validator.iter_errors(doc)]
        if errors:
            print(f"{path}: not a findings file: {'; '.join(errors)}", file=sys.stderr)
            return 2
        docs.append(doc)
    if docs[0]["case"] != docs[1]["case"]:
        print(f"the findings are for different cases: {docs[0]['case']} and {docs[1]['case']}", file=sys.stderr)
        return 2

    result = {
        "against_truth": on_case(load_case(docs[0]["case"], args.cases), *docs),
        "from_findings_alone": on_findings(*docs),
    }
    json.dump(result, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
