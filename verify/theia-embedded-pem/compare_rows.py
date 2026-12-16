"""Compare two scan.run rows files case by case: what moved between two builds.

    python -I verify/theia-embedded-pem/compare_rows.py before.rows.json after.rows.json
"""

import json
import sys

KEYS = ("exact", "found", "noticed", "missed", "extra")


def load(path):
    with open(path, encoding="utf-8") as handle:
        return {row["case"]: row for row in json.load(handle)}


before, after = load(sys.argv[1]), load(sys.argv[2])
for case in sorted(set(before) | set(after)):
    b, a = before.get(case, {}), after.get(case, {})
    if b.get("status") != "scored" and a.get("status") != "scored":
        print(f"{case}: not scored ({b.get('status')} / {a.get('status')})")
        continue
    changes = []
    for key in KEYS:
        if b.get(key) != a.get(key):
            changes.append(f"{key}: {b.get(key)} -> {a.get(key)}")
    print(f"{case}: " + ("no change" if not changes else "; ".join(changes)))
