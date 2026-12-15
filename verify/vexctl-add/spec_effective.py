"""Effective status of one product+vulnerability by the OpenVEX spec's rules.

Independent of vexctl and go-vex. Rules applied (OPENVEX-SPEC.md):
  * "A timestamp in a `statement` entry overrides a timestamp defined at the
    document level" (Inheritance Flow / Timestamps): a statement without its
    own timestamp takes the document's `timestamp` (the issue date), not
    `last_updated`.
  * "VEX is designed to be a sequence of statements, each overriding, but also
    enriching the previous ones": the statement with the latest timestamp
    wins. A tie between different statuses is reported as ambiguous.

Usage: python3 -I spec_effective.py <document.json> <product> <vulnerability>

Output lines (parsed by scenario.sh):
  SPEC_STMT idx=<n> vuln=<id> status=<s> own_timestamp=<t|none> effective_timestamp=<t> source=<own|document.timestamp>
  SPEC_EFFECTIVE status=<s|ambiguous|none> timestamp=<t> statements=<idx,...>
"""

import json
import re
import sys
from datetime import datetime, timezone


def parse_time(value):
    if value is None:
        return None
    # Trim fractional seconds to microseconds and accept a trailing Z.
    value = re.sub(r"(\.\d{6})\d+", r"\1", value)
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    return datetime.fromisoformat(value).astimezone(timezone.utc)


def fmt(dt):
    return "none" if dt is None else dt.strftime("%Y-%m-%dT%H:%M:%S%z")


def main():
    path, product, vuln = sys.argv[1], sys.argv[2], sys.argv[3]
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)

    doc_ts = parse_time(doc.get("timestamp"))
    matching = []
    for idx, st in enumerate(doc.get("statements", [])):
        own = parse_time(st.get("timestamp"))
        eff = own if own is not None else doc_ts
        source = "own" if own is not None else "document.timestamp"
        v = st.get("vulnerability", {})
        names = {v.get("name"), v.get("@id"), *v.get("aliases", [])} - {None}
        prods = {p.get("@id") for p in st.get("products", [])}
        print(
            f"SPEC_STMT idx={idx} vuln={v.get('name')} status={st.get('status')} "
            f"own_timestamp={fmt(own)} effective_timestamp={fmt(eff)} source={source}"
        )
        if vuln in names and product in prods:
            matching.append((eff, idx, st.get("status")))

    if not matching:
        print("SPEC_EFFECTIVE status=none timestamp=none statements=")
        return

    latest = max(m[0] for m in matching)
    winners = [m for m in matching if m[0] == latest]
    statuses = {m[2] for m in winners}
    status = statuses.pop() if len(statuses) == 1 else "ambiguous"
    print(
        f"SPEC_EFFECTIVE status={status} timestamp={fmt(latest)} "
        f"statements={','.join(str(m[1]) for m in winners)}"
    )


if __name__ == "__main__":
    main()
