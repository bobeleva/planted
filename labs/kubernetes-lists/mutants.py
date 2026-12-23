"""Spoil files on purpose and check that the oracle notices every one.

    python mutants.py

Each mutant changes one file in a copy of the tree. Every reader of the oracle must then disagree with the manifest
about that file. The unchanged files are read first, and there the oracle must agree.
"""

from __future__ import annotations

import base64
import json
import re
import shutil
import sys
from pathlib import Path

import generate
from oracle import READERS, check

HERE = Path(__file__).resolve().parent
MUTANTS = HERE / "out" / "mutants"


def path_of(name: str) -> str:
    return f"out/tree/{generate.PLACE}/{name}.yaml"


def edit(tree: Path, name: str, old: str, new: str, *, regex: bool = False) -> str:
    target = tree / path_of(name)
    text = target.read_text(encoding="utf-8")
    changed = re.sub(old, new, text, count=1) if regex else text.replace(old, new, 1)
    if changed == text:
        raise SystemExit(f"the mutant left {name} as it was")
    target.write_text(changed, encoding="utf-8")
    return path_of(name)


OTHER = base64.b64encode(generate.pem(generate.certificate("document-data-block-1")).encode()).decode()


def swap_certificate(tree: Path) -> str:
    """The Secret in a list gets another certificate."""
    return edit(tree, "list-one-data-block", r"tls\.crt: \S+", f"tls.crt: {OTHER}", regex=True)


def drop_item(tree: Path) -> str:
    """A list loses its second Secret."""
    name = "documents-list-data-block"
    return edit(tree, name, rf"- apiVersion: v1\n  kind: Secret\n  metadata:\n    name: {name}-2\n(  .*\n)+", "", regex=True)


def retype_item(tree: Path) -> str:
    """The Secret in a list is no longer of type kubernetes.io/tls."""
    return edit(tree, "list-one-ca-block", "type: kubernetes.io/tls", "type: Opaque")


def rekind_item(tree: Path) -> str:
    """The Secret in a list becomes a ConfigMap."""
    return edit(tree, "list-one-applied-json", '"kind": "Secret"', '"kind": "ConfigMap"')


def rekind_list(tree: Path) -> str:
    """A SecretList whose items have no kind becomes a ConfigMapList."""
    return edit(tree, "secretlist-bare-data-json", '"kind": "SecretList"', '"kind": "ConfigMapList"')


def rename_secret(tree: Path) -> str:
    """The Secret in a list gets another name."""
    return edit(tree, "list-one-stringdata-block", "name: list-one-stringdata-block-1", "name: another")


def move_entry(tree: Path) -> str:
    """The CA certificate moves from ca.crt to an entry that is not one of a TLS Secret."""
    return edit(tree, "secretlist-ca-block", "ca.crt: ", "root.crt: ")


def cut_base64(tree: Path) -> str:
    """The certificate of a single Secret loses characters in the middle."""
    return edit(tree, "document-data-json", r'("tls\.crt": "\S{200})\S{40}', r"\1", regex=True)


def fill_empty(tree: Path) -> str:
    """The control with an empty tls.crt gets a certificate."""
    return edit(tree, "list-one-empty-block", 'tls.crt: ""', f"tls.crt: {OTHER}")


def fill_request(tree: Path) -> str:
    """The control with a certificate request gets a certificate."""
    return edit(tree, "list-one-request-block", r"tls\.crt: \S+", f"tls.crt: {OTHER}", regex=True)


ALL = [swap_certificate, drop_item, retype_item, rekind_item, rekind_list, rename_secret, move_entry, cut_base64,
       fill_empty, fill_request]


def main() -> int:
    generate.generate()
    cases = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))["cases"]
    if check(cases, HERE)[1]:
        print("the oracle does not agree about the unchanged files, run oracle.py")
        return 1
    missed = 0
    for mutant in ALL:
        shutil.rmtree(MUTANTS, ignore_errors=True)
        shutil.copytree(HERE / "out" / "tree", MUTANTS / "out" / "tree")
        target = mutant(MUTANTS)
        case = next(c for c in cases if c["file"] == target)
        noticed = {reader for _, reader, _ in check([case], MUTANTS)[1]}
        missed += len(READERS) - len(noticed)
        print(f"{'noticed' if noticed == set(READERS) else 'MISSED '} {mutant.__doc__} [{', '.join(sorted(noticed))}]")
    shutil.rmtree(MUTANTS, ignore_errors=True)
    print(f"{len(ALL)} mutants, readers: {', '.join(READERS)}, missed: {missed}")
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
