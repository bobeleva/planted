"""Run the whole lab against one cdxgen: write the files, prove the answers, scan, compare.

    python run.py --cdxgen cdxgen                                      # what is on PATH
    python run.py --cdxgen "node /path/to/checkout/bin/cdxgen.js"      # a checkout
    python run.py --image ghcr.io/cdxgen/cdxgen:13.11.0                # a container image

Each scan runs twice: with the trustinspector plugin the installation brings, and with TRUSTINSPECTOR_CMD
naming a program that only fails, which is how cdxgen behaves where it has no plugin.

A file is right when no scan names one of its certificates without the plugin and leaves it out with it, and no
scan names a certificate there that the file does not hold. Exit status 0: every file is right. A certificate
that neither run names is counted in the report and does not make a file wrong.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

import generate
import oracle

HERE = Path(__file__).resolve().parent
OUT = HERE / "out"
SCANS = {
    "directory": ["tree"],
    "rootfs": ["-t", "rootfs", "tree"],
    "image, WORKDIR /app": ["-t", "docker", "image-app.tar"],
    "image, no WORKDIR": ["-t", "docker", "image-root.tar"],
}
PLUGIN = ("with plugin", "without plugin")


def command(args: argparse.Namespace, scan: str, plugin: str, bom_dir: Path) -> tuple[list[str], dict[str, str]]:
    *options, target = SCANS[scan]
    if args.image:
        without = ["-e", "TRUSTINSPECTOR_CMD=/bin/false"] if plugin == "without plugin" else []
        return (
            ["docker", "run", "--rm", "--network", "none", "--entrypoint", "cdxgen", *without,
             "-v", f"{OUT}:/lab", "-v", f"{bom_dir}:/bom", args.image,
             "--include-crypto", *options, "-o", "/bom/bom.json", f"/lab/{target}"],
            dict(os.environ),
        )
    env = {k: v for k, v in os.environ.items() if k != "TRUSTINSPECTOR_CMD"}
    if plugin == "without plugin":
        env["TRUSTINSPECTOR_CMD"] = shutil.which("false") or "/bin/false"
    return (
        [*shlex.split(args.cdxgen), "--include-crypto", *options, "-o", str(bom_dir / "bom.json"), str(OUT / target)],
        env,
    )


def scan_once(args: argparse.Namespace, scan: str, plugin: str) -> dict:
    with tempfile.TemporaryDirectory() as directory:
        bom_dir = Path(directory)
        bom_dir.chmod(0o777)
        line, env = command(args, scan, plugin, bom_dir)
        done = subprocess.run(line, env=env, capture_output=True, text=True, check=False)
        bom = bom_dir / "bom.json"
        if not bom.is_file():
            raise SystemExit(f"{scan}, {plugin}: no BOM (exit {done.returncode})\n{(done.stdout + done.stderr)[-2000:]}")
        return json.loads(bom.read_text(encoding="utf-8"))


def file_of(location: str) -> str:
    """The path inside the tree: no leading slash, no `#data.tls.crt`."""
    return re.sub(r"(\.ya?ml)#(?:data|stringData)\.[^#/]+$", r"\1", location).lstrip("/")


def said(bom: dict) -> dict:
    """The certificates and private keys a CBOM names, each with the files it gives for them."""
    certificates: dict[str, set[str]] = {}
    keys: set[str] = set()
    twice = 0
    for component in bom.get("components", []):
        crypto = component.get("cryptoProperties") or {}
        places = {file_of(o["location"]) for o in (component.get("evidence") or {}).get("occurrences") or []}
        if crypto.get("assetType") == "certificate":
            # docs/CBOM_CERTIFICATES.md: crypto/certificate/<name>@sha256:<whole-DER SHA-256>
            digest = unquote(component["bom-ref"]).rsplit("@sha256:", 1)[-1]
            twice += digest in certificates
            certificates.setdefault(digest, set()).update(places)
        elif (crypto.get("relatedCryptoMaterialProperties") or {}).get("type") == "private-key":
            keys |= places
    return {"certificates": certificates, "keys": keys, "twice": twice}


def tools(bom: dict) -> dict[str, str]:
    entries = ((bom.get("metadata") or {}).get("tools") or {}).get("components") or []
    return {t["name"]: str(t.get("version")) for t in entries if t.get("name") in ("cdxgen", "trustinspector")}


def compare(cases: list[dict], output: dict) -> dict[str, dict]:
    """For each file: the expected certificates that were not named there, and what should not have been."""
    rows = {}
    for case in cases:
        path = case["file"].removeprefix("out/tree/")
        expected = set(case["expect"]["certificates"])
        named = {d for d, places in output["certificates"].items() if path in places}
        rows[case["file"]] = {
            "missing": sorted(expected - named),
            "unexpected": sorted(named - expected),
            "key missing": bool(case["expect"].get("privateKey")) and path not in output["keys"],
        }
    return rows


def table(header: list[str], rows: list[list]) -> str:
    lines = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
    return "\n".join(lines + ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]) + "\n"


def difference(cases: list[dict], results: dict, scan: str, here: str, not_there: str) -> list[tuple[dict, int]]:
    """The files, with a count, whose certificates one of the two runs named and the other did not."""
    pairs = ((c, set(results[(scan, not_there)][c["file"]]["missing"]) - set(results[(scan, here)][c["file"]]["missing"]))
             for c in cases)
    return [(case, len(digests)) for case, digests in pairs if digests]


def report(manifest: dict, results: dict, twice: dict, versions: dict, how: str) -> str:
    cases = manifest["cases"]
    controls = sum(1 for c in cases if c.get("control"))
    held = Counter()
    named = {run: Counter() for run in results}
    for case in cases:
        size = len(case["expect"]["certificates"])
        for key in ("all", case["axes"]["place"]):
            held[key] += size
            for run, rows in results.items():
                named[run][key] += size - len(rows[case["file"]]["missing"])
    with_it, without = PLUGIN

    def wrong(scan: str) -> str:
        rows = [row for plugin in PLUGIN for row in results[(scan, plugin)].values()]
        counts = (sum(len(r["unexpected"]) for r in rows), sum(twice[(scan, p)] for p in PLUGIN),
                  sum(r["key missing"] for r in rows))
        return ", ".join(map(str, counts))

    text = [
        f"# cdxgen {versions['cdxgen']}, trustinspector {versions['trustinspector']}\n",
        f"{versions['date']}, {versions['os']}. {how} Read before the scans by {versions['oracles']}.\n",
        f"{held['all']} certificates in {len(cases) - controls} files, and {controls} controls.\n",
        "## Certificates named at their file\n",
        table(["Scan", "Without the plugin", "With the plugin", "Only without it", "Only with it"],
              [[scan, f"{named[(scan, without)]['all']} of {held['all']}", f"{named[(scan, with_it)]['all']} of {held['all']}",
                sum(n for _, n in difference(cases, results, scan, without, with_it)),
                sum(n for _, n in difference(cases, results, scan, with_it, without))] for scan in SCANS]),
        "Over both runs of each scan, certificates named at a file that does not hold them, certificates listed as "
        "more than one component, and private keys not named at their file: "
        + "; ".join(f"{scan}: {wrong(scan)}" for scan in SCANS) + ".\n",
    ]
    for scan in list(SCANS)[1:]:
        lost = difference(cases, results, scan, without, with_it)
        # the groups describe a rootfs scan; for an image cdxgen adds directories that depend on WORKDIR
        grouped = scan == "rootfs"
        text.append(f"## {scan}: by directory\n")
        text.append(table(
            ["Directory", *(["Covered by"] if grouped else []), "Without the plugin", "With the plugin",
             "Forms lost with it"],
            [[f"`/{place}`", *([group] if grouped else []), f"{named[(scan, without)][place]} of {held[place]}",
              f"{named[(scan, with_it)][place]} of {held[place]}",
              ", ".join(c["axes"]["form"] for c, _ in lost if c["axes"]["place"] == place) or "none"]
             for place, group in generate.PLACES.items()],
        ))
    return "\n".join(text)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    which = parser.add_mutually_exclusive_group(required=True)
    which.add_argument("--cdxgen", help="the command that starts cdxgen")
    which.add_argument("--image", help="a container image to run with docker")
    parser.add_argument("--save", type=Path, help="directory for the BOMs and the report")
    args = parser.parse_args()

    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    written = generate.generate()
    for before, now in zip(manifest["cases"], written["cases"], strict=True):
        if any(before.get(k) != now.get(k) for k in ("file", "sha256", "expect")):
            raise SystemExit(f"{now['file']} is not the file the manifest describes")
    print(f"{len(written['cases'])} files written, as in the manifest", file=sys.stderr)
    _, problems = oracle.check(manifest["cases"], HERE)
    if problems:
        raise SystemExit("the oracle does not agree with the manifest:\n" + "\n".join(problems))
    print("openssl and keytool agree with the manifest", file=sys.stderr)

    results, twice, versions, boms = {}, {}, {}, {}
    for scan in SCANS:
        for plugin in PLUGIN:
            bom = scan_once(args, scan, plugin)
            seen = tools(bom)
            if (plugin == "with plugin") != ("trustinspector" in seen):
                raise SystemExit(f"{scan}, {plugin}: the BOM names the tools {seen}, so this is not the comparison")
            versions.update(seen)
            boms[(scan, plugin)] = bom
            output = said(bom)
            results[(scan, plugin)] = compare(manifest["cases"], output)
            twice[(scan, plugin)] = output["twice"]
            print(f"scanned: {scan}, {plugin}", file=sys.stderr)
    versions["date"] = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    versions["oracles"] = " and ".join(f"{r['name']} ({r['version']})" for r in oracle.versions())
    versions["os"] = f"{platform.system()} {platform.machine()}"
    how = f"Image `{args.image}`." if args.image else f"Command `{args.cdxgen if len(args.cdxgen) < 40 else 'cdxgen'}`."
    text = report(manifest, results, twice, versions, how)
    print(text)

    states = Counter()
    for case in manifest["cases"]:
        rows = {run: result[case["file"]] for run, result in results.items()}
        lost = any(set(rows[(scan, PLUGIN[0])]["missing"]) - set(rows[(scan, PLUGIN[1])]["missing"]) for scan in SCANS)
        good = not lost and not any(row["unexpected"] or row["key missing"] for row in rows.values())
        is_open = case.get("status") == "open"
        states[("fixed" if good else "still open") if is_open else ("right" if good else "wrong")] += 1
    print("Files: " + ", ".join(f"{states[s]} {s}" for s in ("right", "wrong", "still open", "fixed")))
    if args.save:
        args.save.mkdir(parents=True, exist_ok=True)
        (args.save / "README.md").write_text(text, encoding="utf-8")
        for (scan, plugin), bom in boms.items():
            name = re.sub(r"[^a-z]+", "-", f"{scan} {plugin}".lower()).strip("-")
            with gzip.GzipFile(args.save / f"{name}.cdx.json.gz", "wb", mtime=0) as handle:
                handle.write(json.dumps(bom, indent=1).encode())
    return 1 if states["wrong"] else 0


if __name__ == "__main__":
    sys.exit(main())
