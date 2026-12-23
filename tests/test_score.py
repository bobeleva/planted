from planted.cases import load_case
from planted.score import score


def findings(case, vantages, *items):
    """Each item reported at every place the case plants something seen from these vantages."""
    places = sorted({s["locator"] for a in load_case(case)["assets"] for s in a["seen_from"]
                     if s["vantage"] in vantages and s.get("locator")})
    return {
        "tool": "example",
        "version": "0",
        "case": case,
        "vantages": list(vantages),
        "findings": [{"algorithm": a, **({"parameter": p} if p else {}), "locator": where} for a, p in items for where in places],
    }


def placeless(case, vantages, *items):
    return {"tool": "example", "version": "0", "case": case, "vantages": list(vantages),
            "findings": [{"algorithm": a, **({"parameter": p} if p else {})} for a, p in items]}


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
    assert result["noticed"] == ["kex-p256"] and result["missed"] == []


def test_fallback_noticed_while_hybrid_found():
    case = load_case("tls-hybrid-mlkem-config")
    result = score(case, findings("tls-hybrid-mlkem-config", ["config"], ("X25519MLKEM768", None)))
    assert result["exact"] == ["kex-hybrid"]
    assert result["noticed"] == ["kex-x25519-fallback"] and result["wrong"] == []


def test_extra_and_unrecognised_are_counted_apart():
    case = load_case("code-python")
    result = score(
        case,
        findings("code-python", ["source"], ("RSA", "2048"), ("ML-DSA-65", None), ("ChaCha20-Poly1305", None)),
    )
    assert result["exact"] == ["py-rsa-2048"]
    assert result["extra"] == 1
    assert result["unrecognised"] == 1
    # RSA is planted in app.py, so the other assets of the file are noticed, not wrong
    assert sorted(result["noticed"]) == ["py-aes-256", "py-ecdsa-p256", "py-sha-256"]
    assert result["wrong"] == [] and result["missed"] == []


def located(case, vantages, *items):
    doc = findings(case, vantages)
    doc["findings"] = [
        {"algorithm": a, **({"parameter": p} if p else {}), **({"locator": where} if where else {})}
        for a, p, where in items
    ]
    return doc


def test_a_placed_finding_is_credited_only_to_the_asset_planted_there():
    # A base image's CA bundle holds RSA-4096 certificates; that must not count for the planted key.
    case = load_case("keys-on-disk")
    result = score(
        case,
        located(
            "keys-on-disk",
            ["filesystem"],
            ("RSA", "4096", "/scan/etc/ssl/cert.pem"),
            ("Ed25519", None, "/scan/srv/app/keys/ed25519.pem"),
        ),
    )
    assert result["exact"] == ["ed25519"]
    assert "rsa-4096" in result["missed"]
    assert result["elsewhere"] == 1


def test_paths_under_a_mount_point_relative_paths_and_line_numbers_match():
    case = load_case("keys-on-disk")
    result = score(
        case,
        located(
            "keys-on-disk",
            ["filesystem"],
            ("RSA", "4096", "srv/app/keys/rsa-4096.pem"),
            ("ECDSA", "P-256", "/scan/srv/app/keys/ec-p256.sec1.pem"),
        ),
    )
    assert sorted(result["exact"]) == ["ec-p256-sec1", "rsa-4096"]
    assert result["elsewhere"] == 0

    case = load_case("code-python")
    result = score(case, located("code-python", ["source"], ("RSA", "2048", "/app/app.py:11")))
    assert result["exact"] == ["py-rsa-2048"]


def test_a_finding_at_the_right_place_without_the_parameter_is_found():
    case = load_case("keys-on-disk")
    result = score(
        case,
        located(
            "keys-on-disk",
            ["filesystem"],
            ("ECDSA", None, "/srv/app/keys/ec-p256.pk8.pem"),
            ("ECDSA", "P-256", "/somewhere/else.pem"),
        ),
    )
    assert "ec-p256-pkcs8" in result["found"]
    assert "ec-p256-pkcs8" not in result["exact"]


def test_a_file_listed_without_an_algorithm_is_noticed():
    # what cdxgen 13.9.0 writes for a PKCS#12 store it cannot open: the file name, the place, no algorithm
    case = load_case("keystore-java")
    result = score(
        case,
        located(
            "keystore-java",
            ["filesystem"],
            ("keystore.p12", None, "/opt/app/conf/keystore.p12"),
            ("RSA", "4096", "/etc/ssl/certs/ca-certificates.crt"),
        ),
    )
    assert result["exact"] == [] and result["found"] == []
    assert sorted(result["noticed"]) == ["svc-ec", "svc-rsa"]
    assert result["missed"] == [] and result["missed_quantum_vulnerable"] == []


def test_another_family_at_the_place_is_wrong_and_a_family_match_still_wins():
    case = load_case("keys-on-disk")
    result = score(
        case,
        located(
            "keys-on-disk",
            ["filesystem"],
            ("RSA", "2048", "/scan/srv/app/keys/ed25519.pem"),
            ("ECDSA", None, "/scan/srv/app/keys/ec-p256.sec1.pem"),
            ("ec-p256.sec1.pem", None, "/scan/srv/app/keys/ec-p256.sec1.pem"),
        ),
    )
    assert result["wrong"] == ["ed25519"] and result["noticed"] == []
    assert result["found"] == ["ec-p256-sec1"]
    assert sorted(result["missed"]) == ["cert-ec-p256", "ec-p256-pkcs8", "rsa-4096"]


def test_nothing_is_noticed_without_a_place():
    case = load_case("keystore-java")
    result = score(case, located("keystore-java", ["filesystem"], ("keystore.p12", None, None)))
    assert result["noticed"] == []
    assert sorted(result["missed"]) == ["svc-ec", "svc-rsa"]


def test_a_finding_without_a_place_counts_for_nothing():
    case = load_case("keystore-java")
    result = score(case, located("keystore-java", ["filesystem"], ("RSA", "3072", None), ("EC", None, None)))
    assert result["exact"] == [] and result["found"] == []
    assert result["placed"] is False
    assert sorted(result["missed"]) == ["svc-ec", "svc-rsa"]


def test_a_list_of_common_algorithms_read_from_no_file_scores_nothing():
    # the panel's probe of 21.12: ten families, no places, on every case
    common = [("RSA", "2048"), ("RSA", "3072"), ("RSA", "4096"), ("EC", "P-256"), ("EC", "P-384"), ("Ed25519", None),
              ("X25519", None), ("AES", "256"), ("SHA-2", "256"), ("X25519MLKEM768", None)]
    for name in ("keys-on-disk", "k8s-secret-pem", "keystore-jks-jceks", "keystore-java", "tls-rsa2048"):
        case = load_case(name)
        vantages = sorted({s["vantage"] for a in case["assets"] for s in a["seen_from"]})
        result = score(case, placeless(name, vantages, *common))
        assert result["exact"] == [] and result["found"] == [] and result["placed"] is False


def test_a_placeless_finding_does_not_count_when_the_tool_places_its_other_findings():
    case = load_case("keys-on-disk")
    doc = placeless("keys-on-disk", ["filesystem"], ("SHA256-RSA", None), ("ECDSA", None))
    doc["findings"].append({"algorithm": "RSA", "parameter": "4096", "locator": "/app/etc/ssl/certs/ca-certificates.crt"})
    result = score(case, doc)
    assert result["exact"] == [] and result["found"] == []
    assert len(result["missed"]) == 5
    assert result["elsewhere"] == 1


def test_a_tool_may_name_the_entry_of_a_file():
    # cdxgen 13.11.0 on k8s-secret-pem: the certificate of the Secret, at the entry it read. Its documentation
    # says that tls.key is never read, so the key of the same file is not credited with the certificate.
    case = load_case("k8s-secret-pem")
    doc = {"tool": "example", "version": "0", "case": "k8s-secret-pem", "vantages": ["filesystem"], "findings": [
        {"algorithm": "RSA-3072", "parameter": "3072", "locator": "srv/deploy/tls-secret.yaml#data.tls.crt"}]}
    result = score(case, doc)
    assert result["exact"] == ["secret-tls-cert"]
    assert "secret-tls-key" in result["missed"] and result["elsewhere"] == 0

    # a tool that names the file alone is judged as before
    doc["findings"][0]["locator"] = "/scan/srv/deploy/tls-secret.yaml"
    assert sorted(score(case, doc)["exact"]) == ["secret-tls-cert", "secret-tls-key"]

    # an entry the truth does not name does not hide the file
    doc["findings"][0] = {"algorithm": "Ed25519", "locator": "srv/deploy/signing-secret.yaml#stringData.signing.key"}
    assert score(case, doc)["exact"] == ["stringdata-signing-key"]


def test_a_file_named_without_its_entry_is_judged_by_all_it_holds():
    # an EC key and an RSA certificate in one Secret; the tool names the file and RSA, which is right about the
    # file, so the key is noticed and not wrong
    def asset(name, kind, algorithm, parameter, entry):
        return {"id": name, "kind": kind, "algorithm": algorithm, "parameter": parameter, "quantum_vulnerable": True,
                "seen_from": [{"vantage": "filesystem", "locator": f"/srv/tls.yaml#data.{entry}"}]}

    case = {"id": "example", "assets": [
        asset("key", "key", "EC", "P-256", "tls.key"), asset("cert", "certificate", "RSA", "3072", "tls.crt")]}
    doc = {"tool": "example", "version": "0", "case": "example", "vantages": ["filesystem"],
           "findings": [{"algorithm": "RSA", "locator": "srv/tls.yaml"}]}
    result = score(case, doc)
    assert result["found"] == ["cert"] and result["noticed"] == ["key"] and result["wrong"] == []
