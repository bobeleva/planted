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
        {"case": "a", "given": ["filesystem"], "status": "scored", "in_view": 3, "exact": ["x"], "found": [],
         "noticed": ["z"], "missed": ["y"], "extra": 0},
        {"case": "b", "given": [], "status": "not applicable"},
    ]
    text = summary(rows, "example@sha256:0")
    assert "| a | filesystem | 3 | 1 | 0 | z | y | 0 | |" in text
    assert "| b | nothing | | | | | | | not applicable |" in text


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


def test_cdxgen_plain_gives_the_file_system_to_the_source_tree_command(tmp_path):
    tool = TOOLS["cdxgen-plain"]
    assert tool.takes == {"filesystem"}
    assert tool.product == "cdxgen" and tool.image == TOOLS["cdxgen"].image
    rootfs, _ = tool.command("image@sha256:0", tmp_path, tmp_path, ["filesystem"])
    assert rootfs[rootfs.index("image@sha256:0") + 1:] == ["-o", "/out/bom.json", "/app"]
    assert "-t rootfs" in tool.note


def test_seed_lines_give_one_line_for_each_seed():
    from scan.run import seed_lines

    text = seed_lines({"outcomes": [
        {"id": "seed-001", "form": "pem-cert", "stratum": "apart", "place": "/srv/app/tls.crt", "outcome": "missed"},
        {"id": "seed-002", "form": "pkcs12", "stratum": "beside", "place": "/etc/ssl/certs/keystore.p12",
         "outcome": "noticed"},
    ]})
    assert "seed-001 missed  pem-cert     apart  /srv/app/tls.crt" in text
    assert "seed-002 noticed pkcs12       beside /etc/ssl/certs/keystore.p12" in text


def test_seed_summary_pools_the_cases():
    from scan.run import seed_summary

    def part(planted, seen, exact, noticed=0):
        return {"planted": planted, "seen": seen, "exact": exact, "noticed": noticed}

    rows = [
        {"case": "a", "status": "scored", "seeds": {
            "overall": part(4, 2, 1),
            "by_stratum": {"beside": part(2, 2, 1), "apart": part(2, 0, 0)},
            "by_form": {"pem-key": part(2, 2, 1), "pkcs12": part(2, 0, 0, 2)},
            "by_directory": {"/etc/ssl": part(2, 2, 1), "/srv/app": part(2, 0, 0, 2)},
        }},
        {"case": "b", "status": "scored", "seeds": {
            "overall": part(2, 1, 1),
            "by_stratum": {"beside": part(2, 1, 1)},
            "by_form": {"pem-key": part(2, 1, 1)},
            "by_directory": {"/etc/ssl": part(2, 1, 1)},
        }},
        {"case": "c", "status": "not applicable"},
    ]
    text = seed_summary(rows)
    rows[0]["seeds"]["overall"]["noticed"] = 2
    text = seed_summary(rows)
    assert "| a | 2 of 4 (0.15 to 0.85) | 1 | 2 | 2 of 2 (0.34 to 1.00) | 0 of 2 (0.00 to 0.66) |" in text
    assert "| b | 1 of 2 (0.10 to 0.91) | 1 | 0 | 1 of 2 (0.10 to 0.91) | none planted |" in text
    assert "| **all cases** | 3 of 6 (0.19 to 0.81) | 2 | 2 | 3 of 4 (0.30 to 0.95) | 0 of 2 (0.00 to 0.66) |" in text
    assert "| pem-key | 3 of 4 (0.30 to 0.95) | 2 | 0 |" in text
    assert "| pkcs12 | 0 of 2 (0.00 to 0.66) | 0 | 2 |" in text
    assert "| `/etc/ssl` | 3 of 4 (0.30 to 0.95) | 0 |" in text
    assert "| `/srv/app` | 0 of 2 (0.00 to 0.66) | 2 |" in text
    assert "| c |" not in text


def test_no_seed_summary_without_seeds():
    from scan.run import seed_summary

    assert seed_summary([{"case": "a", "status": "scored"}]) == ""


def test_network_tools_join_the_case_on_its_network_and_write_one_file(tmp_path):
    from scan.run import CASE_HOST, NetworkTool

    for name, written in (("testssl", "testssl.json"), ("sslyze", "sslyze.json")):
        tool = TOOLS[name]
        assert isinstance(tool, NetworkTool) and tool.takes == {"network"}
        command, file = tool.command("image@sha256:0", f"{CASE_HOST}:8443", tmp_path, ["network"], network="net-1")
        assert command[:5] == ["docker", "run", "--rm", "--network", "net-1"]
        assert command[-1] == f"{CASE_HOST}:8443"
        assert f"/out/{written}" in command and file == tmp_path / written


def test_testssl_and_sslyze_are_given_no_selection_of_checks(tmp_path):
    """A run with no check named is each tool's default run, the one its documentation starts with."""
    testssl, _ = TOOLS["testssl"].scan("planted.test:8443")
    sslyze, _ = TOOLS["sslyze"].scan("planted.test:8443")
    assert testssl == ["--quiet", "--color", "0", "--warnings", "batch",
                       "--jsonfile-pretty", "/out/testssl.json", "planted.test:8443"]
    assert sslyze == ["--json_out", "/out/sslyze.json", "planted.test:8443"]


def test_a_port_is_read_from_the_way_a_case_writes_it():
    import pytest

    from scan.run import port_of

    assert port_of("tcp/8443") == 8443
    with pytest.raises(RuntimeError):
        port_of("udp/53")


def test_each_tool_reads_its_own_output():
    assert TOOLS["sslyze"].version({"sslyze_version": "7.0.1"}) == "7.0.1"
    assert TOOLS["testssl"].version({"version": "3.2.5 "}) == "3.2.5"
    assert TOOLS["sslyze"].findings({"server_scan_results": []}, "tcp/8443") == []
    cbom = {"metadata": {"tools": [{"name": "CBOMkit-theia", "version": "1.3.0"}]}, "components": []}
    assert TOOLS["cbomkit-theia"].version(cbom) == "1.3.0"
    assert TOOLS["cbomkit-theia"].findings(cbom, "") == []


def test_port_findings_are_listed_in_the_log():
    from scan.run import describe_port

    text = describe_port([{"algorithm": "X25519MLKEM768", "locator": "tcp/8443"}])
    assert "findings at the port: 1" in text
    assert "'X25519MLKEM768' '' at tcp/8443" in text


def test_cbomkit_cli_declines_source_in_a_language_it_does_not_read(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src/app.js").write_text("")
    tool = TOOLS["cbomkit-cli"]
    assert "python" in tool.declines(tmp_path, ["source"])
    assert tool.declines(tmp_path, ["filesystem"]) == ""
    (tmp_path / "src/app.py").write_text("")
    assert tool.declines(tmp_path, ["source"]) == ""


def test_cbomkit_cli_refuses_an_archive_with_another_digest(tmp_path):
    from dataclasses import replace

    import pytest

    packed = tmp_path / "bundle.tar.gz"
    packed.write_bytes(b"not the release")
    (tmp_path / "work").mkdir()
    tool = replace(TOOLS["cbomkit-cli"], archive=packed.as_uri())
    with pytest.raises(RuntimeError, match="sha256"):
        tool.prepare(tmp_path / "work")
