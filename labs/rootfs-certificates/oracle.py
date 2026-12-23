"""Read every file of the lab without cdxgen and say which certificates it holds.

    python oracle.py              # checks out/tree against manifest.json
    python oracle.py --record     # also writes what each reader found into manifest.json

Two readers that share no code with cdxgen, its plugin or each other: the OpenSSL command line, and keytool
of a JDK. Neither goes by the file's name: each file is offered to every form the reader knows. A
Kubernetes manifest is opened with PyYAML first, and `tls.crt` of a kubernetes.io/tls Secret goes to the
reader as a file of its own (https://kubernetes.io/docs/concepts/configuration/secret/#tls-secrets).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
PASSWORD = "changeit"
BLOCK = re.compile(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL)


def _run(*command: str, stdin: bytes = b"") -> bytes:
    """Standard output, or nothing when the reader refused the file."""
    done = subprocess.run(command, input=stdin, capture_output=True, check=False)
    return done.stdout if done.returncode == 0 else b""


def _digests(printed: bytes) -> list[str]:
    """The SHA-256 of the DER of every certificate OpenSSL printed as PEM."""
    return [
        hashlib.sha256(_run("openssl", "x509", "-outform", "DER", stdin=block)).hexdigest()
        for block in BLOCK.findall(printed)
    ]


def openssl(path: Path) -> list[str]:
    name = str(path)
    attempts = (
        ("openssl", "crl2pkcs7", "-nocrl", "-certfile", name),  # PEM, one certificate or several
        ("openssl", "x509", "-inform", "DER", "-in", name),
        ("openssl", "pkcs7", "-print_certs", "-in", name),
        ("openssl", "pkcs12", "-nokeys", "-passin", f"pass:{PASSWORD}", "-in", name),
    )
    for number, command in enumerate(attempts):
        printed = _run(*command)
        if number == 0 and printed:
            printed = _run("openssl", "pkcs7", "-print_certs", stdin=printed)
        found = _digests(printed)
        if found:
            return found
    return []


def keytool(path: Path) -> list[str]:
    fingerprint = re.compile(rb"SHA256: ([0-9A-F:]{95})")
    whole = ("keytool", "-J-Duser.language=en", "-printcert", "-file", str(path))
    store = ("keytool", "-J-Duser.language=en", "-list", "-v", "-storepass", PASSWORD, "-keystore", str(path))
    for command in (whole, store):
        found = fingerprint.findall(_run(*command))
        if found:
            break
    else:
        # -printcert gives up on a PEM file that starts with a private key (mutants.py found this), so the
        # certificate blocks of such a file are handed over one by one, on standard input
        found = [
            value
            for block in BLOCK.findall(path.read_bytes())
            for value in fingerprint.findall(_run(*whole[:3], stdin=block))
        ]
    return [value.decode().replace(":", "").lower() for value in found]


READERS = {"openssl": openssl, "keytool": keytool}


def versions() -> list[dict]:
    java = subprocess.run(["keytool", "-J-version"], capture_output=True, text=True, check=False)
    line = next((x for x in (java.stderr + java.stdout).splitlines() if " version " in x), "unknown")
    return [
        {"name": "openssl", "version": _run("openssl", "version").decode().strip()},
        {"name": "keytool", "version": line.strip()},
    ]


def tls_secrets(path: Path) -> list[bytes] | None:
    """`tls.crt` of each kubernetes.io/tls Secret in the file, or None when it is not a Kubernetes manifest."""
    try:
        documents = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if isinstance(d, dict)]
    except (yaml.YAMLError, UnicodeDecodeError):
        return None
    if not any("apiVersion" in d and "kind" in d for d in documents):
        return None
    held = []
    for document in documents:
        if document["kind"] != "Secret" or document.get("type") != "kubernetes.io/tls":
            continue
        plain = (document.get("stringData") or {}).get("tls.crt")
        coded = (document.get("data") or {}).get("tls.crt")
        if plain:
            held.append(plain.encode())
        elif coded:
            try:
                held.append(base64.b64decode(coded, validate=False))
            except binascii.Error:
                held.append(b"")
    return held


def read(path: Path) -> dict[str, list[str]]:
    held = tls_secrets(path)
    if held is None:
        return {name: reader(path) for name, reader in READERS.items()}
    found: dict[str, list[str]] = {name: [] for name in READERS}
    for content in held:
        with tempfile.NamedTemporaryFile() as handle:
            handle.write(content)
            handle.flush()
            for name, reader in READERS.items():
                found[name] += reader(Path(handle.name))
    return found


def check(cases: list[dict], base: Path) -> tuple[list[dict[str, list[str]]], list[str]]:
    """What each reader found in each file, and every way in which that is not what the manifest says."""
    paths = [base / case["file"] for case in cases]
    problems = [f"{case['file']}: not there" for case, path in zip(cases, paths) if not path.is_file()]
    with ThreadPoolExecutor() as pool:
        found = list(pool.map(lambda p: read(p) if p.is_file() else {name: [] for name in READERS}, paths))
    for case, by_reader in zip(cases, found):
        for name, digests in by_reader.items():
            if sorted(digests) != sorted(case["expect"]["certificates"]):
                problems.append(
                    f"{case['file']}: {name} found {len(digests)} certificate(s) "
                    f"{[d[:12] for d in digests]}, expected {[d[:12] for d in case['expect']['certificates']]}"
                )
    return found, problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--record", action="store_true", help="write what each reader found into manifest.json")
    args = parser.parse_args()
    path = HERE / "manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    found, problems = check(manifest["cases"], HERE)
    for problem in problems:
        print(problem)
    print(f"{len(manifest['cases'])} files read by {' and '.join(READERS)}, {len(problems)} disagreement(s)")
    if args.record and not problems:
        manifest["oracles"] = versions()
        for case, by_reader in zip(manifest["cases"], found):
            case["oracle"] = by_reader
        path.write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
