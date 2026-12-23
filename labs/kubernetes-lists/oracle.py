"""Read every file of the lab without cdxgen and say which certificates its TLS Secrets hold.

    python oracle.py              # checks out/tree against manifest.json
    python oracle.py --record     # also writes what each reader found into manifest.json

Two readers open the YAML. The first is PyYAML with the few lines below that take the items out of a list. The
second is kubectl itself: `kubectl annotate --local` reads a file, takes lists apart and prints the objects, and
needs no cluster. It is used when kubectl is on PATH. Neither shares code with cdxgen. What the readers take out of
`tls.crt` and `ca.crt` then goes to OpenSSL, which must accept it as a certificate.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent


def with_pyyaml(path: Path) -> list[dict]:
    """The objects of a file. A list gives its items, and an item without a kind has that of its list."""
    objects = []
    for document in yaml.safe_load_all(path.read_text(encoding="utf-8")):
        kind = document.get("kind", "") if isinstance(document, dict) else ""
        if kind.endswith("List") and "items" in document:
            inherited = {"kind": kind.removesuffix("List")} if kind != "List" else {}
            objects += [{**inherited, **item} for item in document["items"] or []]
        elif isinstance(document, dict):
            objects.append(document)
    return objects


def with_kubectl(path: Path) -> list[dict]:
    done = subprocess.run(
        ["kubectl", "annotate", "--local", "--overwrite", "-o", "json", "-f", str(path), "lab=read"],
        capture_output=True, text=True, check=False,
    )
    if done.returncode != 0:
        raise RuntimeError(f"kubectl does not read {path.name}: {done.stderr.strip()}")
    objects, rest, decoder = [], done.stdout.strip(), json.JSONDecoder()
    while rest:
        value, end = decoder.raw_decode(rest)
        objects += value["items"] if value["kind"] == "List" else [value]
        rest = rest[end:].strip()
    return objects


READERS = {"PyYAML": with_pyyaml, **({"kubectl": with_kubectl} if shutil.which("kubectl") else {})}


def openssl_digest(content: bytes) -> str | None:
    """SHA-256 of the DER when OpenSSL reads the text as a certificate."""
    done = subprocess.run(["openssl", "x509", "-outform", "DER"], input=content, capture_output=True, check=False)
    return hashlib.sha256(done.stdout).hexdigest() if done.returncode == 0 else None


def certificates(objects: list[dict]) -> list[dict]:
    """https://kubernetes.io/docs/concepts/configuration/secret/#tls-secrets"""
    found = []
    for item in objects:
        if item.get("kind") != "Secret" or item.get("type") != "kubernetes.io/tls":
            continue
        for section in ("data", "stringData"):
            for key in ("tls.crt", "ca.crt"):
                text = (item.get(section) or {}).get(key) or ""
                try:
                    content = base64.b64decode(text, validate=True) if section == "data" else text.encode()
                except binascii.Error:
                    continue
                digest = openssl_digest(content)
                if digest:
                    found.append({"sha256": digest, "secret": item["metadata"]["name"], "entry": f"{section}.{key}"})
    return found


def versions() -> list[dict]:
    def first_line(*command: str) -> str:
        return subprocess.run(command, capture_output=True, text=True, check=False).stdout.splitlines()[0].strip()

    listed = [{"name": "openssl", "version": first_line("openssl", "version").split(" (")[0]},
              {"name": "PyYAML", "version": yaml.__version__}]
    if "kubectl" in READERS:
        listed.append({"name": "kubectl", "version": first_line("kubectl", "version", "--client")})
    return listed


def _sorted(entries: list[dict]) -> list[dict]:
    return sorted(entries, key=lambda e: (e["secret"], e["entry"], e["sha256"]))


def check(cases: list[dict], base: Path) -> tuple[list[dict[str, list[dict]]], list[tuple[str, str, str]]]:
    """What each reader found in each file, and (file, reader, what is wrong) for every disagreement."""
    def read(case: dict) -> dict[str, list[dict]]:
        return {name: _sorted(certificates(reader(base / case["file"]))) for name, reader in READERS.items()}

    with ThreadPoolExecutor() as pool:
        found = list(pool.map(read, cases))
    problems = []
    for case, by_reader in zip(cases, found):
        expected = _sorted(case["expect"]["certificates"])
        problems += [(case["file"], name, f"found {entries}, expected {expected}")
                     for name, entries in by_reader.items() if entries != expected]
    return found, problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--record", action="store_true", help="write what each reader found into manifest.json")
    args = parser.parse_args()
    path = HERE / "manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    found, problems = check(manifest["cases"], HERE)
    for file, reader, what in problems:
        print(f"{file}: {reader} {what}")
    print(f"{len(manifest['cases'])} files read with {' and '.join(READERS)}, {len(problems)} disagreement(s)")
    if args.record and not problems:
        manifest["oracles"] = versions()
        for case, by_reader in zip(manifest["cases"], found):
            case["oracle"] = {name: [e["sha256"] for e in entries] for name, entries in by_reader.items()}
        path.write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
