import json

import pytest

from planted.cases import load_case
from planted.completeness import chapman, main, on_case, on_findings

KEYS = "/srv/app/keys/"


def findings(tool, *items, case="keys-on-disk", prefix=""):
    return {
        "tool": tool,
        "version": "0",
        "case": case,
        "vantages": ["filesystem"],
        "findings": [{"algorithm": a, "locator": prefix + place} for a, place in items],
    }


def test_chapman_matches_the_formula():
    result = chapman(10, 8, 4)
    assert result["total"] == 18.8  # 11 * 9 / 5 - 1
    assert result["seen"] == 14
    assert result["unseen"] == 4.8
    low, high = result["interval"]
    assert low == 14 and high > 18.8


def test_full_overlap_leaves_nothing_unseen():
    result = chapman(5, 5, 5)
    assert result["total"] == 5
    assert result["unseen"] == 0
    assert result["interval"] == [5, 5]


def test_no_overlap_is_not_estimable():
    result = chapman(3, 2, 0)
    assert result["estimable"] is False
    assert result["total"] is None
    assert result["seen"] == 5


def test_the_estimate_is_never_below_what_was_seen():
    # one tool sees a subset of the other: the formula alone gives 3, and 3 were seen
    assert chapman(3, 1, 1)["total"] == 3


def test_impossible_counts_are_refused():
    with pytest.raises(ValueError):
        chapman(2, 3, 4)
    with pytest.raises(ValueError):
        chapman(-1, 3, 0)


def test_on_case_reports_the_truth_next_to_the_estimate():
    case = load_case("keys-on-disk")
    a = findings("a", ("EC", KEYS + "ec-p256.pk8.pem"), ("EC", KEYS + "ec-p256.sec1.pem"), ("RSA", KEYS + "rsa-4096.pem"))
    b = findings("b", ("RSA", KEYS + "rsa-4096.pem"), ("Ed25519", KEYS + "ed25519.pem"), ("EC", KEYS + "ec-p256.pk8.pem"))
    result = on_case(case, a, b)
    assert (result["first"], result["second"], result["both"]) == (3, 3, 2)
    assert result["seen"] == 4
    assert result["total"] == 4.33  # 4 * 4 / 3 - 1
    assert result["truth"] == 5
    assert result["truly_unseen"] == ["cert-ec-p256"]
    assert result["error"] == -0.67


def test_on_case_counts_only_assets_both_tools_could_see():
    case = load_case("tls-rsa2048")
    filesystem = {"tool": "a", "version": "0", "case": "tls-rsa2048", "vantages": ["filesystem"], "findings": []}
    network = {"tool": "b", "version": "0", "case": "tls-rsa2048", "vantages": ["network"], "findings": []}
    result = on_case(case, filesystem, network)
    assert result["vantages"] == []
    assert result["truth"] == 0


def test_on_findings_matches_places_under_different_mount_points():
    a = findings("a", ("RSA", "rsa-4096.pem"), ("EC", "ec-p256.crt"), prefix="/scan/srv/app/keys/")
    b = findings("b", ("RSA-4096", "rsa-4096.pem:1"), ("Ed25519", "ed25519.pem"), prefix="srv/app/keys/")
    result = on_findings(a, b)
    assert (result["first"], result["second"], result["both"]) == (2, 2, 1)
    assert result["total"] == 3.5  # 3 * 3 / 2 - 1


def test_on_findings_leaves_out_what_it_cannot_match():
    a = findings("a", ("RSA", KEYS + "rsa-4096.pem"))
    a["findings"] += [{"algorithm": "RSA"}, {"algorithm": "no-such-algorithm", "locator": "/x"}]
    b = findings("b", ("RSA", KEYS + "rsa-4096.pem"))
    result = on_findings(a, b)
    assert result["left_out"] == [2, 0]
    assert result["both"] == 1


def test_same_family_at_two_places_is_two_assets():
    a = findings("a", ("EC", KEYS + "ec-p256.pk8.pem"), ("EC", KEYS + "ec-p256.sec1.pem"))
    b = findings("b", ("EC", KEYS + "ec-p256.pk8.pem"))
    result = on_findings(a, b)
    assert (result["first"], result["second"], result["both"]) == (2, 1, 1)


def test_cli_prints_both_estimates(tmp_path, capsys):
    a = findings("a", ("RSA", KEYS + "rsa-4096.pem"), ("Ed25519", KEYS + "ed25519.pem"))
    b = findings("b", ("RSA", KEYS + "rsa-4096.pem"))
    paths = []
    for name, doc in (("a.json", a), ("b.json", b)):
        path = tmp_path / name
        path.write_text(json.dumps(doc), encoding="utf-8")
        paths.append(str(path))
    assert main(paths) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["against_truth"]["truth"] == 5
    assert out["from_findings_alone"]["both"] == 1


def test_cli_refuses_findings_for_different_cases(tmp_path, capsys):
    a = findings("a", ("RSA", KEYS + "rsa-4096.pem"))
    b = findings("b", ("RSA", "/etc/tls/server.key"), case="tls-rsa2048")
    paths = []
    for name, doc in (("a.json", a), ("b.json", b)):
        path = tmp_path / name
        path.write_text(json.dumps(doc), encoding="utf-8")
        paths.append(str(path))
    assert main(paths) == 2
    assert "different cases" in capsys.readouterr().err
