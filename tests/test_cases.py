from planted.cases import CASES_DIR, case_dirs
from planted.validate import main


def test_all_cases_are_valid(capsys):
    assert main(CASES_DIR) == 0, capsys.readouterr().out


def test_no_key_material_is_committed():
    forbidden = ("PRIVATE KEY-----",)
    for case_dir in case_dirs():
        for path in case_dir.rglob("*"):
            if path.is_file() and path.suffix not in (".p12", ".jks", ".der"):
                text = path.read_text(encoding="utf-8", errors="ignore")
                assert not any(mark in text for mark in forbidden), f"key material in {path}"
            assert path.suffix not in (".p12", ".jks", ".der", ".key"), f"binary key file committed: {path}"
