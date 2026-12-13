from planted.cases import load_case
from planted.score import score


def findings(case, vantages, *items):
    return {
        "tool": "example",
        "version": "0",
        "case": case,
        "vantages": list(vantages),
        "findings": [{"algorithm": a, **({"parameter": p} if p else {})} for a, p in items],
    }


def test_curve_missing_is_found_not_exact():
    case = load_case("keys-on-disk")
    result = score(case, findings("keys-on-disk", ["filesystem"], ("ECDSA", None), ("RSA", "4096"), ("Ed25519", None)))
    assert result["in_view"] == 5
    assert sorted(result["exact"]) == ["ed25519", "rsa-4096"]
    assert sorted(result["found"]) == ["cert-ec-p256", "ec-p256-pkcs8", "ec-p256-sec1"]
    assert result["missed"] == []


def test_only_assets_in_view_are_judged():
    case = load_case("tls-rsa2048")
    result = score(case, findings("tls-rsa2048", ["filesystem"], ("RSA", "2048")))
    assert result["in_view"] == 2
    assert sorted(result["exact"]) == ["server-cert", "server-key"]

    result = score(case, findings("tls-rsa2048", ["network"], ("RSA-2048", None), ("X25519", None)))
    assert result["in_view"] == 3
    assert result["missed"] == ["kex-p256"]
    assert result["missed_quantum_vulnerable"] == ["kex-p256"]


def test_fallback_missed_while_hybrid_found():
    case = load_case("tls-hybrid-mlkem-config")
    result = score(case, findings("tls-hybrid-mlkem-config", ["config"], ("X25519MLKEM768", None)))
    assert result["exact"] == ["kex-hybrid"]
    assert result["missed"] == ["kex-x25519-fallback"]


def test_extra_and_unrecognised_are_counted_apart():
    case = load_case("code-python")
    result = score(
        case,
        findings("code-python", ["source"], ("RSA", "2048"), ("ML-DSA-65", None), ("ChaCha20-Poly1305", None)),
    )
    assert result["exact"] == ["py-rsa-2048"]
    assert result["extra"] == 1
    assert result["unrecognised"] == 1
    assert sorted(result["missed"]) == ["py-aes-256", "py-ecdsa-p256", "py-sha-256"]
    assert result["missed_quantum_vulnerable"] == ["py-ecdsa-p256"]
