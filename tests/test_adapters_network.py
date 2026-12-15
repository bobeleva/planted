"""The network adapters, on the tools' own output (tests/fixtures/README.md says how it was made)."""

import json
from pathlib import Path

import pytest

from planted.adapters import sslyze, testssl
from planted.cases import CASES_DIR, load_case
from planted.score import score

FIXTURES = Path(__file__).parent / "fixtures"
PORT = "tcp/8443"


def output(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def findings_doc(tool, version, case, findings):
    return {"tool": tool, "version": version, "case": case, "vantages": ["network"], "findings": findings}


def test_testssl_reads_the_certificate_key_and_the_groups():
    found = testssl.testssl_to_findings(output("testssl-3.2.5.tls-rsa2048.json"), PORT)
    assert {"algorithm": "RSA", "parameter": "2048", "locator": PORT} in found
    assert {"algorithm": "prime256v1", "locator": PORT} in found
    assert {"algorithm": "X25519", "locator": PORT} in found
    assert len(found) == 3


def test_testssl_reads_a_hybrid_group_and_an_ec_certificate():
    found = testssl.testssl_to_findings(output("testssl-3.2.5.tls-hybrid-mlkem-config.json"), PORT)
    assert {"algorithm": "X25519MLKEM768", "locator": PORT} in found
    assert {"algorithm": "EC", "parameter": "P-256", "locator": PORT} in found
    assert {"algorithm": "X25519", "locator": PORT} in found
    assert len(found) == 3


def test_testssl_says_which_version_wrote_the_pretty_form():
    assert testssl.version(output("testssl-3.2.5.tls-rsa2048.json")) == "3.2.5"
    assert testssl.version([{"id": "FS_KEMs", "finding": "No KEMs offered"}]) is None


def test_testssl_flat_form_and_the_words_for_nothing():
    flat = [
        {"id": "FS_KEMs", "severity": "LOW", "finding": "No KEMs offered"},
        {"id": "FS_ECDHE_curves", "severity": "OK", "finding": "prime256v1 X25519"},
        {"id": "cert_keySize <cert#1>", "severity": "INFO", "finding": "RSA 2048 bits (exponent is 65537)"},
        {"id": "cert_keySize <cert#2>", "severity": "OK", "finding": "EC 384 bits (curve P-384)"},
        {"id": "cert_signatureAlgorithm", "severity": "OK", "finding": "SHA256 with RSA"},
        {"id": "FS_ciphers", "severity": "INFO", "finding": "TLS_AES_256_GCM_SHA384"},
    ]
    assert testssl.testssl_to_findings(flat, "tcp/443") == [
        {"algorithm": "prime256v1", "locator": "tcp/443"},
        {"algorithm": "X25519", "locator": "tcp/443"},
        {"algorithm": "RSA", "parameter": "2048", "locator": "tcp/443"},
        {"algorithm": "EC", "parameter": "P-384", "locator": "tcp/443"},
    ]


def test_sslyze_reads_the_certificate_key_and_the_groups():
    found = sslyze.sslyze_to_findings(output("sslyze-7.0.1.tls-rsa2048.json"), PORT)
    assert found == [
        {"algorithm": "RSAPublicKey", "parameter": "2048", "locator": PORT},
        {"algorithm": "secp256r1", "locator": PORT},
        {"algorithm": "x25519", "locator": PORT},
    ]


def test_sslyze_reads_a_hybrid_group_and_an_ec_certificate():
    found = sslyze.sslyze_to_findings(output("sslyze-7.0.1.tls-hybrid-mlkem-config.json"), PORT)
    assert found == [
        {"algorithm": "ECPublicKey", "parameter": "secp256r1", "locator": PORT},
        {"algorithm": "x25519", "locator": PORT},
        {"algorithm": "X25519MLKEM768", "locator": PORT},
    ]
    assert sslyze.version(output("sslyze-7.0.1.tls-hybrid-mlkem-config.json")) == "7.0.1"


def test_sslyze_check_that_did_not_complete_gives_nothing():
    doc = {"server_scan_results": [{"scan_result": {
        "certificate_info": {"status": "ERROR", "result": None},
        "supported_groups": {"status": "NOT_SCHEDULED", "result": None},
    }}, {"scan_result": None}]}
    assert sslyze.sslyze_to_findings(doc, PORT) == []


@pytest.mark.parametrize("adapter, version, fixture, case", [
    (testssl.testssl_to_findings, "3.2.5", "testssl-3.2.5.tls-rsa2048.json", "tls-rsa2048"),
    (testssl.testssl_to_findings, "3.2.5", "testssl-3.2.5.tls-hybrid-mlkem-config.json", "tls-hybrid-mlkem-config"),
    (sslyze.sslyze_to_findings, "7.0.1", "sslyze-7.0.1.tls-rsa2048.json", "tls-rsa2048"),
    (sslyze.sslyze_to_findings, "7.0.1", "sslyze-7.0.1.tls-hybrid-mlkem-config.json", "tls-hybrid-mlkem-config"),
])
def test_the_real_outputs_score_against_the_cases(adapter, version, fixture, case):
    """Each fixture is the tool's output on a server started by that case's own scripts."""
    result = score(load_case(case, CASES_DIR), findings_doc("tool", version, case, adapter(output(fixture), PORT)))
    assert result["in_view"] == 3
    assert sorted(result["exact"]) == sorted(
        a["id"] for a in load_case(case, CASES_DIR)["assets"]
        if any(s["vantage"] == "network" for s in a["seen_from"])
    )
    assert result["missed"] == [] and result["unrecognised"] == 0


def test_a_port_finding_is_not_credited_to_a_file():
    """The key file of the server is not in view from the network, and a port is not a path.

    The three network assets share one place, the port. A tool that reports the
    certificate there and no group came to the port and did not say which groups
    it accepts: the two groups are noticed, not missed.
    """
    case = load_case("tls-rsa2048", CASES_DIR)
    doc = findings_doc("tool", "1", "tls-rsa2048", [{"algorithm": "RSA", "parameter": "2048", "locator": PORT}])
    result = score(case, doc)
    assert result["exact"] == ["server-cert"]
    assert sorted(result["noticed"]) == ["kex-p256", "kex-x25519"]
    assert result["missed"] == []
    assert "server-key" not in result["exact"] + result["found"] + result["noticed"] + result["missed"]
