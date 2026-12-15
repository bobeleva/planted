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


def test_curve_is_read_from_the_1_7_field():
    from planted.adapters.cyclonedx import cbom_to_findings

    cbom = {"components": [{
        "type": "cryptographic-asset", "name": "ecPublicKey", "bom-ref": "a",
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"ellipticCurve": "x962/prime256v1"}},
        "evidence": {"occurrences": [{"location": "app.js", "line": 13}]},
    }]}
    assert cbom_to_findings(cbom) == [{"algorithm": "ecPublicKey", "parameter": "x962/prime256v1", "locator": "app.js:13"}]


def test_an_algorithm_with_no_place_that_a_key_refers_to_is_not_a_finding_of_its_own():
    from planted.adapters.cyclonedx import cbom_to_findings

    cbom = {"components": [
        {"type": "cryptographic-asset", "name": "RSA", "bom-ref": "alg",
         "cryptoProperties": {"assetType": "algorithm"}},
        {"type": "cryptographic-asset", "name": "ca.crt key", "bom-ref": "key",
         "cryptoProperties": {"assetType": "related-crypto-material",
                              "relatedCryptoMaterialProperties": {"algorithmRef": "alg", "size": 4096}},
         "evidence": {"occurrences": [{"location": "/etc/ssl/certs/ca.crt"}]}},
        {"type": "cryptographic-asset", "name": "sha-256", "bom-ref": "free",
         "cryptoProperties": {"assetType": "algorithm"}},
    ]}
    assert cbom_to_findings(cbom) == [
        {"algorithm": "RSA", "parameter": "4096", "locator": "/etc/ssl/certs/ca.crt"},
        {"algorithm": "sha-256"},
    ]


def test_a_listed_file_is_a_finding_with_no_algorithm():
    """cbomkit-theia 1.3.0 on tls-hybrid-mlkem-config, as it wrote the component (scan run 49616269671)."""
    from planted.cases import CASES_DIR, load_case
    from planted.score import score

    component = {
        "bom-ref": "0e9a1020-001a-42a0-8afd-aef584d13ad6", "description": "OpenSSL configuration",
        "evidence": {"occurrences": [{"location": "etc/planted/openssl.cnf"}]}, "name": "openssl.cnf",
        "properties": [{"name": "theia:openssl:MinProtocol", "value": "TLSv1.3"},
                       {"name": "theia:openssl:Groups", "value": "X25519MLKEM768:X25519"}],
        "type": "file",
    }
    findings = cbom_to_findings({"components": [component, {"name": "nowhere", "type": "file"}]})
    assert findings == [{"algorithm": "(none named)", "locator": "etc/planted/openssl.cnf"}]

    doc = {"tool": "cbomkit-theia", "version": "1.3.0", "case": "tls-hybrid-mlkem-config",
           "vantages": ["config"], "findings": findings}
    result = score(load_case("tls-hybrid-mlkem-config", CASES_DIR), doc)
    assert sorted(result["noticed"]) == ["kex-hybrid", "kex-x25519-fallback"]
    assert result["missed"] == [] and result["found"] == [] and result["exact"] == []


def _key(name, location, **material):
    return {
        "type": "cryptographic-asset", "name": name,
        "cryptoProperties": {"assetType": "related-crypto-material",
                             "relatedCryptoMaterialProperties": {"type": "private-key", **material}},
        "evidence": {"occurrences": [{"location": location}]},
    }


def test_the_name_of_a_file_is_not_the_name_of_an_algorithm():
    """keys-on-disk as the two tools wrote its keys (scan run 49616269671).

    cdxgen 13.9.0 names a private key it did not parse after its file. The case
    calls the files rsa-4096.pem and ed25519.pem: read as algorithms, the file
    names gave cdxgen two exact findings it never made.
    """
    from planted.cases import CASES_DIR, load_case
    from planted.score import score

    case = load_case("keys-on-disk", CASES_DIR)
    cdxgen = {"components": [
        _key("ec-p256.pk8.pem", "/srv/app/keys/ec-p256.pk8.pem", format="PKCS8"),
        _key("ec-p256.sec1.pem", "/srv/app/keys/ec-p256.sec1.pem", format="EC"),
        _key("ed25519.pem", "/srv/app/keys/ed25519.pem", format="PKCS8"),
        _key("rsa-4096.pem", "/srv/app/keys/rsa-4096.pem", format="PKCS8"),
    ]}
    findings = cbom_to_findings(cdxgen)
    assert {f["algorithm"] for f in findings} == {"(none named)"}
    doc = {"tool": "cdxgen", "version": "13.9.0", "case": "keys-on-disk", "vantages": ["filesystem"],
           "findings": findings}
    result = score(case, doc)
    assert result["exact"] == [] and result["found"] == []
    assert sorted(result["noticed"]) == ["ec-p256-pkcs8", "ec-p256-sec1", "ed25519", "rsa-4096"]

    theia = {"components": [
        _key("ED25519", "srv/app/keys/ed25519.pem", format="PEM"),
        _key("RSA-4096", "srv/app/keys/rsa-4096.pem", format="PEM", size=4096),
        _key("ECDSA", "srv/app/keys/ec-p256.pk8.pem", format="PEM"),
    ]}
    result = score(case, {**doc, "tool": "cbomkit-theia", "findings": cbom_to_findings(theia)})
    assert sorted(result["exact"]) == ["ed25519", "rsa-4096"]
    assert result["found"] == ["ec-p256-pkcs8"]


def test_a_component_with_no_name_and_a_place_is_still_a_finding():
    assert cbom_to_findings({"components": [_key("", "/srv/app/keys/a.pem")]}) == [
        {"algorithm": "(none named)", "locator": "/srv/app/keys/a.pem"}
    ]
