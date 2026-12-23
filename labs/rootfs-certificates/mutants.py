"""Spoil files on purpose and check that the oracle notices every one.

    python mutants.py

An oracle that always agreed would pass the lab as well as a good one does. Each mutant changes one file in
a copy of the tree; the oracle must then disagree with the manifest about that file. Both readers are held
to it separately. The unchanged files are read first, and there the oracle must agree.
"""

from __future__ import annotations

import base64
import json
import re
import shutil
import sys
from pathlib import Path

from oracle import READERS, check

HERE = Path(__file__).resolve().parent
MUTANTS = HERE / "out" / "mutants"
PLACE, SLUG, OTHER, OTHER_SLUG = "etc/tls", "etc-tls", "srv/app/certs", "srv-app-certs"


def _file(form: str, extension: str, place: str = PLACE, slug: str = SLUG) -> str:
    return f"out/tree/{place}/{slug}-{form}{extension}"


def swap_certificate(tree: Path) -> str:
    """A PEM file gets the certificate of another directory."""
    target = _file("pem", ".crt")
    shutil.copyfile(tree / _file("pem", ".crt", OTHER, OTHER_SLUG), tree / target)
    return target


def flip_signature_byte(tree: Path) -> str:
    """One bit of the signature of a DER certificate changes; it still parses."""
    target = _file("der", ".der")
    content = bytearray((tree / target).read_bytes())
    content[-1] ^= 1
    (tree / target).write_bytes(bytes(content))
    return target


def drop_second(tree: Path) -> str:
    """A bundle of two loses its second certificate."""
    target = _file("bundle", ".pem")
    first = (tree / target).read_bytes().split(b"-----END CERTIFICATE-----\n")[0]
    (tree / target).write_bytes(first + b"-----END CERTIFICATE-----\n")
    return target


def swap_pkcs7(tree: Path) -> str:
    """A PKCS#7 file gets the certificate of another directory."""
    target = _file("pkcs7", ".p7b")
    shutil.copyfile(tree / _file("pkcs7", ".p7b", OTHER, OTHER_SLUG), tree / target)
    return target


def swap_pkcs12(tree: Path) -> str:
    """A PKCS#12 store gets the certificate and key of another directory."""
    target = _file("pkcs12", ".p12")
    shutil.copyfile(tree / _file("pkcs12", ".p12", OTHER, OTHER_SLUG), tree / target)
    return target


def swap_secret_data(tree: Path) -> str:
    """The base64 of a Secret's tls.crt becomes that of another certificate."""
    target = _file("k8s-data", ".yaml")
    other = base64.b64encode((tree / _file("pem", ".crt")).read_bytes()).decode()
    text = (tree / target).read_text(encoding="utf-8")
    (tree / target).write_text(re.sub(r"tls\.crt: \S+", f"tls.crt: {other}", text), encoding="utf-8")
    return target


def retype_secret(tree: Path) -> str:
    """A Secret is no longer of type kubernetes.io/tls."""
    target = _file("k8s-stringdata", ".yaml")
    text = (tree / target).read_text(encoding="utf-8")
    (tree / target).write_text(text.replace("type: kubernetes.io/tls", "type: Opaque"), encoding="utf-8")
    return target


def cut_base64(tree: Path) -> str:
    """A PEM block loses a line in the middle."""
    target = _file("pem", ".crt", OTHER, OTHER_SLUG)
    lines = (tree / target).read_text(encoding="utf-8").splitlines(keepends=True)
    (tree / target).write_text("".join(lines[:3] + lines[4:]), encoding="utf-8")
    return target


def certificate_beside_key(tree: Path) -> str:
    """A control that should hold only a key also holds a certificate."""
    target = _file("key", ".key")
    with (tree / target).open("ab") as handle:
        handle.write((tree / _file("pem", ".crt")).read_bytes())
    return target


def fill_empty_secret(tree: Path) -> str:
    """The control Secret with an empty tls.crt gets a certificate."""
    target = _file("k8s-empty", ".yaml")
    filled = base64.b64encode((tree / _file("pem", ".crt")).read_bytes()).decode()
    text = (tree / target).read_text(encoding="utf-8")
    (tree / target).write_text(text.replace('tls.crt: ""', f"tls.crt: {filled}"), encoding="utf-8")
    return target


ALL = [swap_certificate, flip_signature_byte, drop_second, swap_pkcs7, swap_pkcs12, swap_secret_data,
       retype_secret, cut_base64, certificate_beside_key, fill_empty_secret]


def main() -> int:
    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    by_file = {case["file"]: case for case in manifest["cases"]}
    failures = 0
    for mutate in ALL:
        shutil.rmtree(MUTANTS, ignore_errors=True)
        for place in (PLACE, OTHER):
            shutil.copytree(HERE / "out" / "tree" / place, MUTANTS / "out" / "tree" / place)
        case = by_file[mutate(MUTANTS)]
        _, before = check([case], HERE)
        _, after = check([case], MUTANTS)
        noticed = [name for name in READERS if any(f": {name} found" in problem for problem in after)]
        good = not before and len(noticed) == len(READERS)
        failures += not good
        print(f"{'noticed' if good else 'MISSED '}  {mutate.__name__:<24} {mutate.__doc__.strip()} [{', '.join(noticed) or 'nobody'}]")
    shutil.rmtree(MUTANTS, ignore_errors=True)
    print(f"{len(ALL) - failures} of {len(ALL)} mutants noticed by both readers")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
