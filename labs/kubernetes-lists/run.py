"""Run the whole lab against one cdxgen: write the files, prove the answers, scan, compare.

    python run.py --cdxgen cdxgen                                      # what is on PATH
    python run.py --cdxgen "node /path/to/checkout/bin/cdxgen.js"      # a checkout
    python run.py --image ghcr.io/cdxgen/cdxgen:13.11.0                # a container image

A file is right when both scans name each of its certificates once, at that file, with the entry and the Secret
that hold it, and name no other certificate there. Exit status 0: every file is right, or marked open in the manifest.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import json
import os
import platform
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
SCANS = {"directory": [], "rootfs": ["-t", "rootfs"]}


def scan(args: argparse.Namespace, options: list[str]) -> dict:
    # Without its plugin cdxgen reads the Secrets in /srv of a root file system itself. With it, 13.11.0 does not:
    # https://github.com/cdxgen/cdxgen/issues/5138. That is not the question here.
    without_plugin = "rootfs" in options
    with tempfile.TemporaryDirectory() as directory:
        bom_dir = Path(directory)
        bom_dir.chmod(0o777)
        env = {k: v for k, v in os.environ.items() if k != "TRUSTINSPECTOR_CMD"}
        if args.image:
            line = ["docker", "run", "--rm", "--network", "none", "--entrypoint", "cdxgen",
                    *(["-e", "TRUSTINSPECTOR_CMD=/bin/false"] if without_plugin else []),
                    "-v", f"{OUT}:/lab", "-v", f"{bom_dir}:/bom", args.image,
                    "--include-crypto", *options, "-o", "/bom/bom.json", "/lab/tree"]
        else:
            if without_plugin:
                env["TRUSTINSPECTOR_CMD"] = shutil.which("false") or "/bin/false"
            line = [*shlex.split(args.cdxgen), "--include-crypto", *options, "-o", str(bom_dir / "bom.json"),
                    str(OUT / "tree")]
        done = subprocess.run(line, env=env, capture_output=True, text=True, check=False)
        bom = bom_dir / "bom.json"
        if not bom.is_file():
            raise SystemExit(f"no BOM (exit {done.returncode})\n{(done.stdout + done.stderr)[-2000:]}")
        return json.loads(bom.read_text(encoding="utf-8"))


def output_of(*command: str) -> str:
    return subprocess.run(command, capture_output=True, text=True, check=False).stdout.strip() or "unknown"


def said(bom: dict) -> list[tuple[str, str, str, str]]:
    """(file, SHA-256 of the DER, Secret, entry) for every place where the CBOM names a certificate."""
    named = []
    for component in bom.get("components", []):
        if (component.get("cryptoProperties") or {}).get("assetType") != "certificate":
            continue
        # docs/CBOM_CERTIFICATES.md: crypto/certificate/<name>@sha256:<whole-DER SHA-256>
        digest = unquote(component["bom-ref"]).rsplit("@sha256:", 1)[-1]
        secret = next((p["value"] for p in component.get("properties", []) if p["name"] == "cdx:crypto:k8sSecretName"), "")
        for occurrence in (component.get("evidence") or {}).get("occurrences") or []:
            file, _, entry = occurrence["location"].lstrip("/").partition("#")
            named.append((file, digest, secret, entry))
    return named


def compare(cases: list[dict], bom: dict) -> dict[str, dict]:
    named = Counter(said(bom))
    rows = {}
    for case in cases:
        path = case["file"].removeprefix("out/tree/")
        expected = {(path, c["sha256"], c["secret"], c["entry"]) for c in case["expect"]["certificates"]}
        here = {k: n for k, n in named.items() if k[0] == path}
        rows[case["file"]] = {
            "named": len(expected & here.keys()),
            "missing": len(expected - here.keys()),
            "unexpected": len(here.keys() - expected) + sum(n - 1 for n in here.values()),
        }
    return rows


def private_keys_in(bom: dict) -> int:
    """How many of the lab's private keys can be read in the CBOM, as PEM or as base64 of it. It must be none."""
    text = json.dumps(bom)
    keys = 0
    for file in (OUT / "tree").rglob("*.yaml"):
        for item in oracle.with_pyyaml(file):
            if item.get("kind") != "Secret":
                continue
            coded = (item.get("data") or {}).get("tls.key") or ""
            plain = (item.get("stringData") or {}).get("tls.key") or base64.b64decode(coded).decode()
            keys += bool(plain) and (plain.splitlines()[2] in text or generate.b64(plain) in text)
    return keys


def table(header: list[str], rows: list[list]) -> str:
    lines = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
    return "\n".join(lines + ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]) + "\n"


def report(manifest: dict, results: dict[str, dict], keys: dict[str, int], versions: dict, how: str) -> str:
    cases = [c for c in manifest["cases"] if not c.get("control")]
    controls = [c for c in manifest["cases"] if c.get("control")]

    def count(scan: str, wrapper: str) -> str:
        rows = [results[scan][c["file"]] for c in cases if c["axes"]["wrapper"] == wrapper]
        return f"{sum(r['named'] for r in rows)} of {sum(r['named'] + r['missing'] for r in rows)}"

    held = sum(len(c["expect"]["certificates"]) for c in cases)
    text = [
        f"# cdxgen {versions['cdxgen']}\n",
        f"{versions['date']}, {versions['os']}. {how} Read before the scans by {versions['oracles']}.\n",
        f"{held} certificates in {len(cases)} files, and {len(controls)} controls. Certificates named at their file, "
        "with their Secret and entry:\n",
        table(["What the file is", *SCANS],
              [[what, *(count(s, w) for s in SCANS)] for w, (_, what) in generate.WRAPPERS.items()]),
        "Certificates named where there is none, or twice at one place, or with another Secret or entry: "
        + ", ".join(f"{s} {sum(r['unexpected'] for r in results[s].values())}" for s in SCANS)
        + ". Private keys that can be read in the CBOM: "
        + ", ".join(f"{s} {keys[s]}" for s in SCANS) + ".\n",
    ]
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
    _, problems = oracle.check(manifest["cases"], HERE)
    if problems:
        raise SystemExit("the oracle does not agree with the manifest:\n" + "\n".join(map(str, problems)))
    print(f"{len(written['cases'])} files written, read with {' and '.join(oracle.READERS)}: as in the manifest", file=sys.stderr)

    boms = {name: scan(args, options) for name, options in SCANS.items()}
    results = {name: compare(manifest["cases"], bom) for name, bom in boms.items()}
    keys = {name: private_keys_in(bom) for name, bom in boms.items()}
    tools = ((boms["directory"].get("metadata") or {}).get("tools") or {}).get("components") or []
    versions = {
        "cdxgen": next(str(t.get("version")) for t in tools if t.get("name") == "cdxgen"),
        "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "os": f"{platform.system()} {platform.machine()}",
        "oracles": ", ".join(f"{o['name']} ({o['version']})" for o in oracle.versions()),
    }
    if args.image:
        digests = output_of("docker", "image", "inspect", "--format", "{{join .RepoDigests \", \"}}", args.image)
        node = output_of("docker", "run", "--rm", "--network", "none", "--entrypoint", "node", args.image, "--version")
        how = f"Image `{args.image}` ({digests}), Node.js {node}."
    else:
        how = f"Command `{args.cdxgen if len(args.cdxgen) < 40 else 'cdxgen'}`."
    text = report(manifest, results, keys, versions, how)
    print(text)

    states = Counter()
    for case in manifest["cases"]:
        good = not any(r[case["file"]][k] for r in results.values() for k in ("missing", "unexpected"))
        is_open = case.get("status") == "open"
        states[("fixed" if good else "still open") if is_open else ("right" if good else "wrong")] += 1
    print("Files: " + ", ".join(f"{states[s]} {s}" for s in ("right", "wrong", "still open", "fixed")))
    if args.save:
        args.save.mkdir(parents=True, exist_ok=True)
        (args.save / "README.md").write_text(text, encoding="utf-8")
        for name, bom in boms.items():
            with gzip.GzipFile(args.save / f"{name}.cdx.json.gz", "wb", mtime=0) as handle:
                handle.write(json.dumps(bom, indent=1).encode())
    return 1 if states["wrong"] or any(keys.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
