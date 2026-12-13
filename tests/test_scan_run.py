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
