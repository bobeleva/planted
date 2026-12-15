#!/usr/bin/env bash
# Does `vexctl add` change the timestamps of statements it did not touch,
# and with them the effective status of a product+vulnerability pair?
#
# Usage: scenario.sh <label> <tooldir> <verdict-file>
#   <tooldir> holds the vexctl binary under test and govex-effective (build.sh).
#
# Two input documents, identical except that one carries "last_updated":
#   timestamp     2023-01-01T00:00:00Z   (document issued)
#   last_updated  2023-03-01T00:00:00Z   (variant "with" only)
#   #0 CVE-2023-1111  pkg:generic/demo@1.0.0   not_affected  no timestamp -> inherits 2023-01-01
#   #1 CVE-2023-1111  pkg:generic/demo@1.0.0   affected      timestamp 2023-02-01
#   #2 CVE-2023-2222  pkg:generic/other@2.0.0  fixed         timestamp 2023-03-01
# By the spec the latest statement for demo + CVE-2023-1111 is #1 (affected).
# `vexctl add` then appends an unrelated statement (CVE-2023-3333 on
# pkg:generic/unrelated@3.0.0, fixed) dated 2023-04-01 via SOURCE_DATE_EPOCH.
set -euo pipefail

label="$1"
tools="$2"
verdict_file="$3"
here="$(cd "$(dirname "$0")" && pwd)"
vexctl="$tools/vexctl"
govex="$tools/govex-effective"
work="$(mktemp -d)"

PRODUCT="pkg:generic/demo@1.0.0"
VULN="CVE-2023-1111"
ADD_TIME="2023-04-01T00:00:00Z"

hr() { printf '\n==================== %s ====================\n' "$*"; }

write_doc() { # $1 = variant (with|without), $2 = output path
  local lu=""
  if [ "$1" = with ]; then
    lu='"last_updated": "2023-03-01T00:00:00Z",'
  fi
  cat > "$2" <<EOF
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://example.com/vex/verify-vexctl-add-$1",
  "author": "Verifier",
  "timestamp": "2023-01-01T00:00:00Z",
  $lu
  "version": 3,
  "statements": [
    {
      "vulnerability": { "name": "CVE-2023-1111" },
      "products": [ { "@id": "pkg:generic/demo@1.0.0" } ],
      "status": "not_affected",
      "justification": "vulnerable_code_not_present"
    },
    {
      "timestamp": "2023-02-01T00:00:00Z",
      "vulnerability": { "name": "CVE-2023-1111" },
      "products": [ { "@id": "pkg:generic/demo@1.0.0" } ],
      "status": "affected",
      "action_statement": "Upgrade demo to 1.0.1"
    },
    {
      "timestamp": "2023-03-01T00:00:00Z",
      "vulnerability": { "name": "CVE-2023-2222" },
      "products": [ { "@id": "pkg:generic/other@2.0.0" } ],
      "status": "fixed"
    }
  ]
}
EOF
}

cat > "$work/scan.sarif.json" <<'EOF'
{
  "version": "2.1.0",
  "$schema": "https://json.schemastore.org/sarif-2.1.0-rtm.5.json",
  "runs": [
    {
      "tool": { "driver": { "name": "minimal-scanner", "rules": [ { "id": "CVE-2023-1111" } ] } },
      "results": [
        { "ruleId": "CVE-2023-1111", "message": { "text": "pkg:generic/demo@1.0.0 is vulnerable to CVE-2023-1111" } }
      ]
    }
  ]
}
EOF

run_filter() { # $1 = VEX document; prints one FILTER line
  local out="$work/filter.out.json" err="$work/filter.err" n
  if "$vexctl" filter "$work/scan.sarif.json" "$1" > "$out" 2> "$err"; then
    n="$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(sum(1 for r in d.get("runs") or [] for x in (r.get("results") or []) if x.get("ruleId")=="CVE-2023-1111"))' "$out")"
    if [ "$n" -gt 0 ]; then
      echo "FILTER result=kept (finding CVE-2023-1111 still reported, i.e. treated as affected)"
    else
      echo "FILTER result=suppressed (finding CVE-2023-1111 removed, i.e. treated as not_affected/fixed)"
    fi
  else
    echo "FILTER result=error"
  fi
  sed 's/^/  [vexctl filter stderr] /' "$err"
}

evaluate() { # $1 = document, $2 = tag (before|after), $3 = variant
  local doc="$1" tag="$2" v="$3"
  echo "--- effective status, $tag, by the spec's rules (spec_effective.py, independent of vexctl/go-vex)"
  python3 -I "$here/spec_effective.py" "$doc" "$PRODUCT" "$VULN" | tee "$work/$v.spec.$tag"
  echo "--- effective status, $tag, by go-vex (ExtractStatements + EffectiveStatement, same go-vex as this vexctl)"
  "$govex" "$doc" "$PRODUCT" "$VULN" | tee "$work/$v.govex.$tag"
  echo "--- vexctl filter, $tag (minimal SARIF with one $VULN finding)"
  run_filter "$doc" | tee "$work/$v.filter.$tag"
}

for variant in with without; do
  hr "$label | input document $variant last_updated"
  before="$work/$variant.before.json"
  after="$work/$variant.after.json"
  write_doc "$variant" "$before"

  echo "--- BEFORE: input document (full JSON)"
  cat "$before"
  echo
  evaluate "$before" before "$variant"

  echo
  echo "--- RUN: SOURCE_DATE_EPOCH=$ADD_TIME vexctl add --file after.json before.json pkg:generic/unrelated@3.0.0 CVE-2023-3333 fixed"
  SOURCE_DATE_EPOCH="$ADD_TIME" "$vexctl" add --file "$after" "$before" \
    "pkg:generic/unrelated@3.0.0" "CVE-2023-3333" fixed
  echo "--- AFTER: document written by vexctl add (full JSON)"
  cat "$after"
  echo
  evaluate "$after" after "$variant"

  echo
  echo "--- COMPARISON ($label, $variant last_updated)"
  python3 -I - "$work" "$variant" "$label" <<'PY' | tee -a "$verdict_file"
import re, sys
work, variant, label = sys.argv[1:4]

def lines(name):
    with open(f"{work}/{variant}.{name}") as fh:
        return fh.read().splitlines()

def kv(line):
    return dict(re.findall(r"(\w+)=(\S+)", line))

def stmts(tag):
    return {int(kv(l)["idx"]): kv(l) for l in lines(f"spec.{tag}") if l.startswith("SPEC_STMT ")}

def first(name, prefix):
    return kv(next(l for l in lines(name) if l.startswith(prefix)))

b, a = stmts("before"), stmts("after")
changed = []
for idx in sorted(b):  # pre-existing statements keep their index; add appends
    if b[idx]["effective_timestamp"] != a[idx]["effective_timestamp"]:
        changed.append(
            f"#{idx} {b[idx]['vuln']} {b[idx]['status']}: effective timestamp "
            f"{b[idx]['effective_timestamp']} ({b[idx]['source']}) -> "
            f"{a[idx]['effective_timestamp']} ({a[idx]['source']})"
        )
pinned = [
    f"#{idx} own timestamp written as {a[idx]['own_timestamp']} (was inheriting {b[idx]['effective_timestamp']})"
    for idx in sorted(b)
    if b[idx]["source"] == "document.timestamp" and a[idx]["source"] == "own"
]
sb, sa = first("spec.before", "SPEC_EFFECTIVE")["status"], first("spec.after", "SPEC_EFFECTIVE")["status"]
gb, ga = first("govex.before", "GOVEX_EFFECTIVE")["status"], first("govex.after", "GOVEX_EFFECTIVE")["status"]
fb, fa = first("filter.before", "FILTER")["result"], first("filter.after", "FILTER")["result"]

tag = f"[{label} | {variant} last_updated]"
print(f"{tag} statements pinned by add: {pinned or 'none'}")
print(f"{tag} untouched statements whose effective timestamp changed: {changed or 'none'}")
print(f"{tag} effective status of demo@1.0.0 + CVE-2023-1111 by spec rules: {sb} -> {sa}")
print(f"{tag} effective status by go-vex EffectiveStatement:               {gb} -> {ga}")
print(f"{tag} vexctl filter on a SARIF finding for CVE-2023-1111:           {fb} -> {fa}")
if changed and (sb != sa or gb != ga):
    verdict = "REPRODUCED (untouched statement re-dated and effective status changed)"
elif changed:
    verdict = "PARTLY REPRODUCED (untouched statement re-dated, effective status unchanged)"
else:
    verdict = "NOT REPRODUCED (no untouched statement changed its effective timestamp)"
print(f"{tag} VERDICT: {verdict}")
PY
done

overall="$(grep -F "[$label | with last_updated] VERDICT:" "$verdict_file" | tail -1 | sed 's/.*VERDICT: //')"
control="$(grep -F "[$label | without last_updated] VERDICT:" "$verdict_file" | tail -1 | sed 's/.*VERDICT: //')"
echo "RESULT $label: ${overall%% (*} (claim scenario, document with last_updated); control without last_updated: ${control%% (*}" | tee -a "$verdict_file"
