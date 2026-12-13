import json
from pathlib import Path

from planted.adapters.cyclonedx import cbom_to_findings
from planted.normalize import normalize

SAMPLE = Path(__file__).parent / "fixtures" / "sample.cbom.json"


def load():
    return cbom_to_findings(json.loads(SAMPLE.read_text(encoding="utf-8")))


def test_algorithm_components_keep_parameter_and_locator():
    found = load()
    assert {"algorithm": "RSA-2048", "parameter": "2048", "locator": "app.py:11"} in found
    assert {"algorithm": "ECDSA", "parameter": "secp256r1"} in found


def test_key_material_follows_its_algorithm_reference():
    key = next(f for f in load() if f.get("locator") == "/srv/app/keys/ec-p256.pk8.pem")
    assert key == {"algorithm": "ECDSA", "parameter": "256", "locator": "/srv/app/keys/ec-p256.pk8.pem"}
    # A key size of 256 does not name the curve: the family is known, the parameter is not.
    assert normalize(key["algorithm"], key["parameter"]) == ("EC", None)


def test_certificate_reports_its_subject_key():
    normalised = [normalize(f["algorithm"], f.get("parameter")) for f in load()]
    assert normalised.count(("RSA", "2048")) >= 2


def test_nested_components_are_read_and_other_types_skipped():
    found = load()
    assert {"algorithm": "ML-KEM-768", "parameter": "768"} in found
    assert all(f["algorithm"] != "not-crypto" for f in found)


def test_a_component_seen_in_several_places_gives_one_finding_per_place():
    cbom = {
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg",
                "name": "RSA-4096",
                "cryptoProperties": {"assetType": "algorithm"},
                "evidence": {"occurrences": [{"location": "/scan/a.pem"}, {"location": "/scan/b.pem"}]},
            }
        ]
    }
    assert cbom_to_findings(cbom) == [
        {"algorithm": "RSA-4096", "locator": "/scan/a.pem"},
        {"algorithm": "RSA-4096", "locator": "/scan/b.pem"},
    ]
