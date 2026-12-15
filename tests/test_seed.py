import json
import shutil
import subprocess
import sys

import pytest

from planted.seed import ALGORITHMS, FORMS, available_forms, directory_of, plant, recall, verify, wilson

needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs the openssl command")


def tree(tmp_path):
    """A small system: one directory that holds a certificate already, three that hold none."""
    (tmp_path / "etc/tls").mkdir(parents=True)
    (tmp_path / "etc/tls/server.crt").write_text("the system's own certificate")
    (tmp_path / "srv/app").mkdir(parents=True)
    (tmp_path / "var/lib/data").mkdir(parents=True)
    (tmp_path / "proc/1").mkdir(parents=True)
    return tmp_path


def reported(manifest, ids, parameter=True):
    """Findings of a tool that saw exactly these seeds, under its own mount point."""
    findings = [{"algorithm": "RSA", "parameter": "4096", "locator": "/scan/etc/tls/server.crt"}]
    for asset in manifest["assets"]:
        if asset["id"] in ids:
            finding = {"algorithm": asset["algorithm"], "locator": "/scan" + asset["seen_from"][0]["locator"]}
            if parameter and asset.get("parameter"):
                finding["parameter"] = asset["parameter"]
            findings.append(finding)
    return {"tool": "t", "version": "1", "case": "seeded", "vantages": ["filesystem"], "findings": findings}


@needs_openssl
def test_every_seed_is_what_the_manifest_says(tmp_path):
    root = tree(tmp_path)
    count = 2 * len(available_forms())
    manifest = plant(root, count, rng=3)
    assert len(manifest["assets"]) == count
    assert verify(root, manifest) == []
    assert {a["form"] for a in manifest["assets"]} == set(available_forms())
    assert {a["stratum"] for a in manifest["assets"]} == {"beside", "apart"}
    for asset in manifest["assets"]:
        place = asset["seen_from"][0]["locator"]
        assert not place.startswith("/proc")
        assert place.startswith("/etc/tls/") == (asset["stratum"] == "beside")


@needs_openssl
def test_each_form_is_planted_in_both_strata(tmp_path):
    manifest = plant(tree(tmp_path), 2 * len(available_forms()), rng=1)
    for form in available_forms():
        assert {a["stratum"] for a in manifest["assets"] if a["form"] == form} == {"beside", "apart"}


@needs_openssl
def test_each_form_is_planted_with_more_than_one_algorithm(tmp_path):
    forms = available_forms()
    manifest = plant(tree(tmp_path), 4 * len(forms), rng=1)
    for form in forms:
        planted = {(a["algorithm"], a.get("parameter")) for a in manifest["assets"] if a["form"] == form}
        assert len(planted) == 4
    assert {(a["algorithm"], a.get("parameter")) for a in manifest["assets"]} == set(ALGORITHMS)


@pytest.mark.skipif(shutil.which("keytool") is None or shutil.which("openssl") is None,
                    reason="needs keytool and openssl")
def test_java_stores_are_planted_and_read_back(tmp_path):
    root = tree(tmp_path)
    manifest = plant(root, 3 * len(FORMS), rng=2)
    assert verify(root, manifest) == []
    stores = [a for a in manifest["assets"] if a["form"] in ("jks", "jceks")]
    assert {a["form"] for a in stores} == {"jks", "jceks"}
    assert {a["algorithm"] for a in stores} == {"RSA", "EC", "Ed25519"}
    magic = {"jks": bytes.fromhex("feedfeed"), "jceks": bytes.fromhex("cececece")}
    for asset in stores:
        sighting = asset["seen_from"][0]
        assert sighting["needs"] == "store password: changeit"
        assert (root / sighting["locator"].lstrip("/")).read_bytes()[:4] == magic[asset["form"]]


def test_without_keytool_the_java_stores_are_left_out(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: None if name == "keytool" else "/usr/bin/" + name)
    forms = available_forms()
    assert "jks" not in forms and "jceks" not in forms
    assert set(forms) == set(FORMS) - {"jks", "jceks"}


@needs_openssl
def test_a_key_inside_json_keeps_its_line_breaks_escaped(tmp_path):
    root = tree(tmp_path)
    manifest = plant(root, 2 * len(available_forms()), rng=6)
    inside = [a for a in manifest["assets"] if a["form"] == "pem-json"]
    assert inside
    for asset in inside:
        text = (root / asset["seen_from"][0]["locator"].lstrip("/")).read_text()
        assert "-----BEGIN PRIVATE KEY-----\\n" in text
        assert json.loads(text)["private_key"].startswith("-----BEGIN PRIVATE KEY-----\n")


@needs_openssl
def test_nothing_that_exists_is_overwritten(tmp_path):
    root = tree(tmp_path)
    plant(root, 24, rng=5)
    assert (root / "etc/tls/server.crt").read_text() == "the system's own certificate"
    names = [p.name for p in root.rglob("*") if p.is_file()]
    assert len(names) == 25
    assert len(set(p for p in root.rglob("*") if p.is_file())) == 25


@needs_openssl
def test_the_same_rng_gives_the_same_places(tmp_path):
    first, second = tmp_path / "a", tmp_path / "b"
    first.mkdir()
    second.mkdir()
    one, two = plant(tree(first), 12, rng=9), plant(tree(second), 12, rng=9)
    strip = lambda m: [(a["form"], a["algorithm"], a.get("parameter"), a["seen_from"][0]["locator"]) for a in m["assets"]]
    assert strip(one) == strip(two)
    assert strip(one) != strip(plant(tree(tmp_path / "c"), 12, rng=10)) if (tmp_path / "c").mkdir() is None else True


@needs_openssl
def test_a_changed_seed_fails_verification(tmp_path):
    root = tree(tmp_path)
    manifest = plant(root, 6, rng=2)
    manifest["assets"][0]["algorithm"] = "DSA"
    (root / manifest["assets"][1]["seen_from"][0]["locator"].lstrip("/")).unlink()
    problems = verify(root, manifest)
    assert len(problems) == 2 and "is not there" in problems[1]


@needs_openssl
def test_recall_by_stratum_and_form(tmp_path):
    manifest = plant(tree(tmp_path), 12, rng=4)
    beside = [a["id"] for a in manifest["assets"] if a["stratum"] == "beside"]
    result = recall(manifest, reported(manifest, beside))
    assert result["overall"] == {
        "planted": 12, "seen": 6, "exact": 6, "noticed": 0, "rate": 0.5, "interval": [0.254, 0.746],
    }
    assert result["by_stratum"]["beside"]["rate"] == 1.0
    assert result["by_stratum"]["apart"]["rate"] == 0.0
    assert set(result["by_form"]) == {a["form"] for a in manifest["assets"]}
    assert len(result["missed"]) == 6
    # every seed beside key material lies in /etc/tls, and that is where the tool looked
    assert result["by_directory"]["/etc/tls"]["rate"] == 1.0
    assert all(part["seen"] == 0 for place, part in result["by_directory"].items() if place != "/etc/tls")
    assert [o["outcome"] for o in result["outcomes"]] == [
        "exact" if a["stratum"] == "beside" else "missed" for a in manifest["assets"]
    ]
    # one place of the system's own was reported; at a rate of one half that suggests two
    assert result["if_native_found_at_seed_rate"]["native_places_reported"] == 1
    assert result["if_native_found_at_seed_rate"]["total"] == 2.0


@needs_openssl
def test_a_seed_listed_without_an_algorithm_is_noticed_not_missed(tmp_path):
    manifest = plant(tree(tmp_path), 6, rng=4)
    first, second = manifest["assets"][0], manifest["assets"][1]
    doc = reported(manifest, [first["id"]])
    # the tool lists the second seed's file under its file name and opens nothing
    doc["findings"].append({"algorithm": "keystore.p12", "locator": "/scan" + second["seen_from"][0]["locator"]})
    result = recall(manifest, doc)
    assert result["overall"]["seen"] == 1 and result["overall"]["noticed"] == 1
    assert result["noticed"] == [second["id"]]
    assert second["id"] not in result["missed"] and len(result["missed"]) == 4
    assert result["by_form"][second["form"]]["noticed"] == 1
    assert result["outcomes"][1]["outcome"] == "noticed"


def test_directory_of_a_seed():
    assert directory_of("/etc/ssl/certs/tls.crt") == "/etc/ssl"
    assert directory_of("/srv/app/keys/ca.pem") == "/srv/app"
    assert directory_of("/root/ca.cer") == "/root"
    assert directory_of("/usr/share/apk/keys/armv7/tls.crt") == "/usr/share"


@needs_openssl
def test_a_seed_reported_without_its_parameter_is_seen_but_not_exact(tmp_path):
    manifest = plant(tree(tmp_path), 6, rng=4)
    result = recall(manifest, reported(manifest, [a["id"] for a in manifest["assets"]], parameter=False))
    with_parameter = sum(1 for a in manifest["assets"] if a.get("parameter"))
    assert result["overall"]["seen"] == 6
    assert result["overall"]["exact"] == 6 - with_parameter


@needs_openssl
def test_no_estimate_when_no_seed_is_seen(tmp_path):
    manifest = plant(tree(tmp_path), 6, rng=4)
    result = recall(manifest, reported(manifest, []))
    assert result["overall"]["rate"] == 0.0
    assert result["if_native_found_at_seed_rate"] is None


def test_wilson_interval():
    assert wilson(0, 0) is None
    assert wilson(0, 24) == [0.0, 0.138]
    assert wilson(24, 24) == [0.862, 1.0]
    assert wilson(6, 12) == [0.254, 0.746]


@needs_openssl
def test_command_line_plants_and_scores(tmp_path):
    root = tree(tmp_path / "system") if (tmp_path / "system").mkdir() is None else None
    seeds = tmp_path / "seeds.json"
    planted = subprocess.run(
        [sys.executable, "-m", "planted.seed", "plant", "--root", str(root), "--count", "6", "--rng", "1",
         "--manifest", str(seeds)],
        capture_output=True, text=True,
    )
    assert planted.returncode == 0, planted.stderr
    assert "6 seeds planted" in planted.stdout
    manifest = json.loads(seeds.read_text())
    findings = tmp_path / "findings.json"
    findings.write_text(json.dumps(reported(manifest, [manifest["assets"][0]["id"]])))
    scored = subprocess.run(
        [sys.executable, "-m", "planted.seed", "score", str(seeds), str(findings)], capture_output=True, text=True,
    )
    assert scored.returncode == 0, scored.stderr
    assert json.loads(scored.stdout)["overall"]["seen"] == 1
