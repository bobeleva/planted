from scan.run import TOOLS, summary, tool_version_from_cbom


def test_version_is_read_from_the_tools_own_output():
    new_style = {"metadata": {"tools": {"components": [{"name": "cdxgen", "version": "12.9.3"}]}}}
    old_style = {"metadata": {"tools": [{"name": "CBOMkit-theia", "version": "1.3.0"}]}}
    assert tool_version_from_cbom(new_style, "cdxgen") == "12.9.3"
    assert tool_version_from_cbom(old_style, "cbomkit-theia") == "1.3.0"
    assert tool_version_from_cbom({"metadata": {}}, "cdxgen") is None


def test_every_tool_says_what_it_takes_and_where_its_command_is_documented():
    for tool in TOOLS.values():
        assert tool.takes
        assert tool.documented_at.startswith("https://")


def test_summary_lists_scored_and_unscored_cases():
    rows = [
        {"case": "a", "given": ["filesystem"], "status": "scored", "in_view": 2, "exact": ["x"], "found": [],
         "missed": ["y"], "extra": 0},
        {"case": "b", "given": [], "status": "not applicable"},
    ]
    text = summary(rows, "example@sha256:0")
    assert "| a | filesystem | 2 | 1 | 0 | y | 0 | |" in text
    assert "| b | nothing | | | | | | not applicable |" in text


def test_absolute_symlinks_are_kept_inside_the_unpacked_tree(tmp_path):
    from scan.run import relink_absolute_symlinks

    (tmp_path / "usr/share").mkdir(parents=True)
    (tmp_path / "usr/share/ca.crt").write_text("cert")
    (tmp_path / "etc/ssl").mkdir(parents=True)
    (tmp_path / "etc/ssl/ca.pem").symlink_to("/usr/share/ca.crt")
    (tmp_path / "etc/ssl/near.pem").symlink_to("ca.pem")

    assert relink_absolute_symlinks(tmp_path) == 1
    assert (tmp_path / "etc/ssl/ca.pem").read_text() == "cert"
    assert (tmp_path / "etc/ssl/near.pem").read_text() == "cert"


def test_describe_counts_distinct_findings():
    from scan.run import describe

    cbom = {"components": [{"type": "cryptographic-asset", "cryptoProperties": {"assetType": "algorithm"}}]}
    text = describe(cbom, [{"algorithm": "RSA", "locator": "/scan/a/b/c.pem"}, {"algorithm": "RSA", "locator": "/scan/a/b/c.pem"}])
    assert "'algorithm': 1" in text
    assert "2 x 'RSA' '' at .../b/c.pem" in text


def test_raw_output_is_shown_for_each_planted_place_in_view():
    from scan.run import raw_at_planted

    manifest = {"assets": [
        {"id": "key", "seen_from": [{"vantage": "filesystem", "locator": "/srv/keys/a.pem"}]},
        {"id": "port", "seen_from": [{"vantage": "network", "locator": "tcp/8443"}]},
    ]}
    cbom = {"components": [
        {"name": "a.pem", "type": "cryptographic-asset", "cryptoProperties": {"assetType": "certificate"}},
        {"name": "other", "type": "library"},
    ]}
    text = raw_at_planted(cbom, manifest, ["filesystem"])
    assert "-- /srv/keys/a.pem (key): 1 component(s) name 'a.pem'" in text
    assert '"assetType": "certificate"' in text
    assert "port" not in text


def test_cdxgen_is_run_with_its_documented_cbom_command(tmp_path):
    tool = TOOLS["cdxgen"]
    source, _ = tool.command("image@sha256:0", tmp_path, tmp_path, ["source"])
    rootfs, _ = tool.command("image@sha256:0", tmp_path, tmp_path, ["filesystem"])
    assert source[source.index("image@sha256:0") + 1:] == ["-o", "/out/bom.json", "/app"]
    assert rootfs[rootfs.index("image@sha256:0") + 1:] == ["-t", "rootfs", "-o", "/out/bom.json", "/app"]
    assert source[source.index("--entrypoint") + 1] == "cbom"


def test_seed_summary_pools_the_cases():
    from scan.run import seed_summary

    def part(planted, seen, exact):
        return {"planted": planted, "seen": seen, "exact": exact}

    rows = [
        {"case": "a", "status": "scored", "seeds": {
            "overall": part(4, 2, 1),
            "by_stratum": {"beside": part(2, 2, 1), "apart": part(2, 0, 0)},
            "by_form": {"pem-key": part(2, 2, 1), "pkcs12": part(2, 0, 0)},
        }},
        {"case": "b", "status": "scored", "seeds": {
            "overall": part(2, 1, 1),
            "by_stratum": {"beside": part(2, 1, 1)},
            "by_form": {"pem-key": part(2, 1, 1)},
        }},
        {"case": "c", "status": "not applicable"},
    ]
    text = seed_summary(rows)
    assert "| a | 2 of 4 (0.15 to 0.85) | 1 | 2 of 2 (0.34 to 1.00) | 0 of 2 (0.00 to 0.66) |" in text
    assert "| b | 1 of 2 (0.10 to 0.91) | 1 | 1 of 2 (0.10 to 0.91) | none planted |" in text
    assert "| **all cases** | 3 of 6 (0.19 to 0.81) | 2 | 3 of 4 (0.30 to 0.95) | 0 of 2 (0.00 to 0.66) |" in text
    assert "| pem-key | 3 of 4 (0.30 to 0.95) | 2 |" in text
    assert "| pkcs12 | 0 of 2 (0.00 to 0.66) | 0 |" in text
    assert "| c |" not in text


def test_no_seed_summary_without_seeds():
    from scan.run import seed_summary

    assert seed_summary([{"case": "a", "status": "scored"}]) == ""
