"""Check that every case manifest is well formed and agrees with its files.

    python -m planted.validate

This does not prove that the truth is true. That is the job of each case's
verify.sh, which runs inside the built image.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

from .cases import CASES_DIR, SCHEMA_DIR, case_dirs
from .normalize import normalize

REQUIRED_FILES = ("case.yaml", "Dockerfile", "verify.sh")


def check_case(case_dir: Path, validator: Draft202012Validator) -> list[str]:
    problems: list[str] = []
    for name in REQUIRED_FILES:
        if not (case_dir / name).is_file():
            problems.append(f"missing {name}")
    manifest_path = case_dir / "case.yaml"
    if not manifest_path.is_file():
        return problems

    with manifest_path.open(encoding="utf-8") as handle:
        manifest = yaml.safe_load(handle)

    schema_errors = sorted(validator.iter_errors(manifest), key=lambda e: list(e.path))
    for error in schema_errors:
        where = "/".join(str(part) for part in error.path) or "(top)"
        problems.append(f"schema: {where}: {error.message}")
    if schema_errors:
        return problems

    if manifest["id"] != case_dir.name:
        problems.append(f"id '{manifest['id']}' does not match directory '{case_dir.name}'")

    target_vantages = {target["vantage"] for target in manifest["targets"]}
    seen_ids: set[str] = set()
    for asset in manifest["assets"]:
        label = f"asset '{asset['id']}'"
        if asset["id"] in seen_ids:
            problems.append(f"{label}: id used twice")
        seen_ids.add(asset["id"])

        family, parameter = normalize(asset["algorithm"], asset.get("parameter"))
        if family != asset["algorithm"] or parameter != asset.get("parameter"):
            problems.append(
                f"{label}: '{asset['algorithm']}' / '{asset.get('parameter')}' is not canonical "
                f"(normalises to '{family}' / '{parameter}')"
            )

        for sighting in asset["seen_from"]:
            if sighting["vantage"] not in target_vantages:
                problems.append(f"{label}: seen from '{sighting['vantage']}', which is not among the targets")
            if "repo_file" in sighting:
                problems.extend(f"{label}: {p}" for p in _check_line(case_dir, sighting))
    return problems


def _check_line(case_dir: Path, sighting: dict) -> list[str]:
    path = (case_dir / sighting["repo_file"]).resolve()
    if case_dir.resolve() not in path.parents:
        return [f"repo_file '{sighting['repo_file']}' is outside the case directory"]
    if not path.is_file():
        return [f"repo_file '{sighting['repo_file']}' does not exist"]
    if "line" not in sighting:
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    number = sighting["line"]
    if number > len(lines):
        return [f"{sighting['repo_file']} has no line {number}"]
    if sighting["contains"] not in lines[number - 1]:
        return [f"{sighting['repo_file']}:{number} does not contain '{sighting['contains']}'"]
    return []


def main(cases_dir: Path = CASES_DIR) -> int:
    schema = json.loads((SCHEMA_DIR / "case.schema.json").read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    failed = 0
    dirs = case_dirs(cases_dir)
    for case_dir in dirs:
        problems = check_case(case_dir, validator)
        if problems:
            failed += 1
            print(f"FAIL {case_dir.name}")
            for problem in problems:
                print(f"     {problem}")
        else:
            print(f"ok   {case_dir.name}")
    print(f"{len(dirs) - failed} of {len(dirs)} cases valid")
    return 1 if failed or not dirs else 0


if __name__ == "__main__":
    sys.exit(main())
