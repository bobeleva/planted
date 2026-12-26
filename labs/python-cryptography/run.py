"""Run the whole lab against one cdxgen: write the programs, prove the answers, scan, compare.

    python run.py --image ghcr.io/cdxgen/cdxgen:13.12.0                # a container image
    python run.py --cdxgen cdxgen                                      # what is on PATH
    python run.py --cdxgen "node /path/to/checkout/bin/cdxgen.js"      # a checkout

A program is right when the CBOM names its algorithm at its file and names nothing there that the program does not use. A
control is right when the CBOM names nothing at its file. Exit status 0: every program and every control is right, or it
is marked open in the manifest.
"""

from __future__ import annotations

import argparse
import gzip
import json
import platform
import re
import shlex
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import generate
import oracle
from uses import USES, plain

HERE = Path(__file__).resolve().parent
# what `cbom -t python` stands for, and no installation of requirements.txt: atom reads the source, not the packages
OPTIONS = ["-t", "python", "--include-crypto", "--evidence", "--deep", "--spec-version", "1.7", "--no-install-deps"]
VERDICTS = {
    "named": "the algorithm is named",
    "other": "only something less exact or something else that is true is named, such as the hash inside a signature",
    "wrong": "an algorithm is named that the program does not use",
    "silent": "no algorithm is named",
}


def scan(args: argparse.Namespace) -> tuple[dict, dict]:
    """The CBOM, and the `usages` slice that cdxgen has had atom write for it in the same run."""
    with tempfile.TemporaryDirectory() as directory:
        results = Path(directory)
        results.chmod(0o777)
        if args.image:
            command = ["docker", "run", "--rm", "--network", "none", "--entrypoint", "cdxgen", "-v", f"{generate.APP}:/app:ro",
                       "-v", f"{results}:/results", args.image]
            app, out = "/app", "/results"
        else:
            command, app, out = shlex.split(args.cdxgen), str(generate.APP), str(results)
        # both slices would be written elsewhere otherwise, and one of them into the current directory
        slices = ["--usages-slices-file", f"{out}/usages.json", "--deps-slices-file", f"{out}/deps.json"]
        done = subprocess.run([*command, *OPTIONS, *slices, "-o", f"{out}/bom.json", app], capture_output=True, text=True, check=False)
        if not (results / "bom.json").is_file():
            raise SystemExit(f"no CBOM (exit {done.returncode})\n{(done.stdout + done.stderr)[-2000:]}")
        bom = json.loads((results / "bom.json").read_text(encoding="utf-8"))
        usages = results / "usages.json"
        return bom, json.loads(usages.read_text(encoding="utf-8")) if usages.is_file() else {}


def named(bom: dict) -> dict[str, set[str]]:
    """The names of the algorithms at each file."""
    names = defaultdict(set)
    for component in bom.get("components", []):
        if (component.get("cryptoProperties") or {}).get("assetType") == "algorithm":
            for occurrence in (component.get("evidence") or {}).get("occurrences") or []:
                names[occurrence["location"].removeprefix("/app/").lstrip("/").split("#")[0]].add(component["name"])
    return names


def verdict(algorithm: str, names: set[str]) -> str:
    use = USES[algorithm]
    if any(not re.fullmatch(f"{use.named}|{use.also}", plain(name)) for name in names):
        return "wrong"
    if any(re.fullmatch(use.named, plain(name)) for name in names):
        return "named"
    return "other" if names else "silent"


def called(usages: dict) -> dict[str, set[str]]:
    """The names of the library that atom's `usages` slice ties to a call, at each file."""
    names = defaultdict(set)
    for scope in usages.get("objectSlices", []):
        for usage in scope.get("usages") or []:
            for call in usage.get("argToCalls") or []:
                if call.get("position") in (-1, 0):  # a call of the thing itself or of a method of it, not with it
                    names[scope["fileName"]] |= {(usage.get("targetObj") or {}).get("typeFullName") or "", call.get("resolvedMethod") or ""}
    return {file: {n for n in found if n.startswith(oracle.ALGORITHMS) and not n.startswith(oracle.HARMLESS)} for file, found in names.items()}


def tied(case: dict, names: dict[str, set[str]]) -> bool:
    """Whether every name of the library that this program calls is among them."""
    use = USES[case["axes"]["algorithm"]]
    here = names.get(case["file"].removeprefix("out/app/"), set())
    return all(any(f"{name}.".startswith(f"{use.module}.{wanted}.") for name in here) for wanted in use.names)


def table(header: list[str], rows: list[list]) -> str:
    lines = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
    return "\n".join(lines + ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]) + "\n"


def output_of(*command: str) -> str:
    return subprocess.run(command, capture_output=True, text=True, check=False).stdout.strip() or "unknown"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    which = parser.add_mutually_exclusive_group(required=True)
    which.add_argument("--cdxgen", help="the command that starts cdxgen")
    which.add_argument("--image", help="a container image to run with docker")
    parser.add_argument("--save", type=Path, help="directory for the report and the CBOM")
    args = parser.parse_args()

    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    for before, now in zip(manifest["cases"], generate.generate()["cases"], strict=True):
        if any(before[key] != now[key] for key in ("file", "sha256", "expect")):
            raise SystemExit(f"{now['file']} is not the program that the manifest describes")
    _, problems = oracle.check(manifest["cases"], HERE)
    if problems:
        raise SystemExit("the oracle does not agree with the manifest:\n" + "\n".join(problems))
    print(f"{len(manifest['cases'])} programs written and run: as in the manifest", file=sys.stderr)

    bom, usages = scan(args)
    names, in_usages = named(bom), called(usages)
    programs = [case for case in manifest["cases"] if not case.get("control")]
    controls = [case for case in manifest["cases"] if case.get("control")]
    at = {case["file"]: names.get(case["file"].removeprefix("out/app/"), set()) for case in manifest["cases"]}
    verdicts = {case["file"]: verdict(case["axes"]["algorithm"], at[case["file"]]) for case in programs}
    marks = {case["file"]: "yes" if verdicts[case["file"]] == "named" else ", ".join(sorted(at[case["file"]])) or "-" for case in programs}
    by_way = {way: Counter(verdicts[case["file"]] for case in programs if case["axes"]["way"] == way) for way in generate.WAYS}
    grid = [[f"{use.algorithm}, `{use.module.rsplit('.', 1)[1]}.{next(iter(use.names))}`",
             *(marks[case["file"]] for case in programs if case["axes"]["algorithm"] == name)] for name, use in USES.items()]

    tools = ((bom.get("metadata") or {}).get("tools") or {}).get("components") or []
    release = next((str(tool.get("version")) for tool in tools if tool.get("name") == "cdxgen"), "unknown")
    if args.image:
        digests = output_of("docker", "image", "inspect", "--format", "{{join .RepoDigests \", \"}}", args.image)
        node = output_of("docker", "run", "--rm", "--network", "none", "--entrypoint", "node", args.image, "--version")
        how = f"Image `{args.image}` ({digests}), Node.js {node}."
    else:
        words = shlex.split(args.cdxgen)
        checkout = next((Path(word).parent.parent for word in words if word.endswith("bin/cdxgen.js")), None)
        how = (f"A checkout at {output_of('git', '-C', str(checkout), 'rev-parse', '--short=9', 'HEAD')}, Node.js {output_of(words[0], '--version')}."
               if checkout else "The cdxgen of this machine.")
    total = sum(by_way.values(), Counter())
    text = "\n".join([
        f"# cdxgen {release}\n",
        f"{datetime.now(timezone.utc):%Y-%m-%d}, {platform.system()} {platform.machine()}. {how} Options: `{' '.join(OPTIONS)}`. "
        f"The programs were run before the scan, with Python {platform.python_version()}.\n",
        f"{len(programs)} programs, {len(USES)} uses of the library in {len(generate.WAYS)} ways of importing it:\n",
        table(["", *generate.WAYS, "all"], [[what, *(by_way[way][key] for way in generate.WAYS), total[key]] for key, what in VERDICTS.items()]),
        "What the CBOM names at each program. `yes` stands for the algorithm itself, `-` for nothing:\n",
        table(["The program uses", *generate.WAYS], grid),
        f"Controls at which the CBOM names an algorithm: {sum(bool(at[case['file']]) for case in controls)} of {len(controls)}.\n",
        *([f"For information: in the same run atom's `usages` slice ties the calls of {sum(tied(case, in_usages) for case in programs)} of "
           f"{len(programs)} programs to the library's own names, and has a call of an algorithm at "
           f"{sum(bool(in_usages.get(case['file'].removeprefix('out/app/'))) for case in controls)} of {len(controls)} controls.\n"] if usages else []),
    ])
    print(text)

    states = Counter()
    for case in manifest["cases"]:
        good = not at[case["file"]] if case.get("control") else verdicts[case["file"]] == "named"
        states[("fixed" if good else "still open") if case.get("status") == "open" else ("right" if good else "wrong")] += 1
    print("Cases: " + ", ".join(f"{states[state]} {state}" for state in ("right", "wrong", "still open", "fixed")))
    if args.save:
        args.save.mkdir(parents=True, exist_ok=True)
        (args.save / "README.md").write_text(text, encoding="utf-8")
        with gzip.GzipFile(args.save / "bom.cdx.json.gz", "wb", mtime=0) as handle:
            handle.write(json.dumps(bom, indent=1).encode())
    return 1 if states["wrong"] else 0


if __name__ == "__main__":
    sys.exit(main())
