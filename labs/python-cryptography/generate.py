"""Write the lab's programs: every algorithm of uses.py in every way of importing it, and the controls.

    python generate.py            # writes out/app and manifest.json

Keys and nonces are made when a program runs, not here, so two runs of the generator write the same bytes.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

from controls import CONTROLS, OWN_HASHES
from uses import USES, Use, body

HERE = Path(__file__).resolve().parent
OUT = HERE / "out"
APP = OUT / "app"
REQUIREMENTS = "cryptography==51.0.1\n"
END = '\n\nif __name__ == "__main__":\n    run(b"planted")\n'

# how a program gets a name of the library
WAYS = {
    "name": "`from … import AESGCM`",
    "module": "`from … import aead`, then `aead.AESGCM`",
    "full": "`import ….aead`, then `….aead.AESGCM`",
    "module_alias": "`import ….aead as library`, then `library.AESGCM`",
    "alias": "`from … import AESGCM as Algorithm`",
    "assigned": "`from … import AESGCM`, then `Algorithm = AESGCM`",
}


def imported(use: Use, way: str) -> tuple[str, list[str], dict[str, str]]:
    """The import, the assignments after it, and how the program then writes each name."""
    package, leaf = use.module.rsplit(".", 1)
    listed = ", ".join(use.names)
    renamed = ", ".join(f"{name} as {other}" for name, other in use.names.items())
    return {
        "name": (f"from {use.module} import {listed}", [], {name: name for name in use.names}),
        "module": (f"from {package} import {leaf}", [], {name: f"{leaf}.{name}" for name in use.names}),
        "full": (f"import {use.module}", [], {name: f"{use.module}.{name}" for name in use.names}),
        "module_alias": (f"import {use.module} as library", [], {name: f"library.{name}" for name in use.names}),
        "alias": (f"from {use.module} import {renamed}", [], use.names),
        "assigned": (f"from {use.module} import {listed}", [f"{other} = {name}" for name, other in use.names.items()], use.names),
    }[way]


def program(use: Use, way: str) -> str:
    line, assignments, written = imported(use, way)
    standard = [i for i in use.imports if "cryptography" not in i]
    # as isort puts them: `import` lines first, then `from` lines by module
    library = sorted([line, *(i for i in use.imports if i not in standard)], key=lambda i: (i.startswith("from"), i.split()[1]))
    blocks = [standard, library, [*assignments, *use.constants]]
    head = "\n\n".join("\n".join(block) for block in blocks if block)
    lines = "\n".join(f"    {statement}" for statement in body(use, written))
    return f'"""{use.does}"""\n\n{head}\n\n\ndef run(message: bytes) -> dict:\n{lines}\n{END}'


def write(name: str, text: str) -> dict:
    path = APP / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return {"file": path.relative_to(HERE).as_posix(), "sha256": hashlib.sha256(text.encode()).hexdigest()}


def generate() -> dict:
    shutil.rmtree(OUT, ignore_errors=True)
    write("requirements.txt", REQUIREMENTS)
    cases = []
    for name, use in USES.items():
        for way in WAYS:
            cases.append({
                **write(f"{name}/{way}.py", program(use, way)), "axes": {"algorithm": name, "way": way},
                "expect": {"algorithm": use.algorithm},
            })
    write("controls/hashes.py", OWN_HASHES)
    for name, (what, text) in CONTROLS.items():
        cases.append({
            **write(f"controls/{name}.py", text + END), "control": True, "what": what,
            "expect": {"algorithm": None, "mustNot": ["an algorithm at this file"]},
        })
    return {
        "about": "Small programs that use one algorithm of the Python library cryptography. expect.algorithm is the algorithm "
                 "that the program uses. A CBOM must name it at the file of the program, in whatever way the program imports it, "
                 "and must not name one that the program does not use. uses.py says which names count. A control uses none. "
                 "sha256 is the digest of the file.",
        "authors": [{"name": "Anastasia Bobeleva", "github": "bobeleva"}],
        "license": "Apache-2.0",
        "generator": {"command": "python generate.py"},
        "oracles": [],
        "axes": {"algorithm": list(USES), "way": list(WAYS)},
        "cases": cases,
    }


def main() -> None:
    path = HERE / "manifest.json"
    before = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    manifest = generate()
    # what the oracle found stays with a case as long as the case stays the same
    manifest["oracles"] = before.get("oracles", [])
    known = {case["file"]: case for case in before.get("cases", [])}
    for case in manifest["cases"]:
        old = known.get(case["file"], {})
        if old.get("sha256") == case["sha256"]:
            case.update({key: old[key] for key in ("oracle", "status", "issue") if key in old})
    path.write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(manifest['cases'])} programs written to {APP.relative_to(HERE)}")


if __name__ == "__main__":
    main()
