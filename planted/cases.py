"""Find and load case manifests."""

from __future__ import annotations

from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
CASES_DIR = REPO / "cases"
SCHEMA_DIR = REPO / "schema"


def case_dirs(cases_dir: Path = CASES_DIR) -> list[Path]:
    return sorted(p for p in cases_dir.iterdir() if p.is_dir())


def load_case(case_id: str, cases_dir: Path = CASES_DIR) -> dict:
    path = cases_dir / case_id / "case.yaml"
    if not path.is_file():
        raise FileNotFoundError(f"no such case: {case_id} (looked for {path})")
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)
