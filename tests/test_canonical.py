from ztmcp import canonical


def test_bidi_and_zero_width_are_flagged():
    text = "normal\u202eevil\u202c\u200b\u2060text"
    labels = {f.label for f in canonical.scan_control_chars(text)}
    assert "bidi_control" in labels
    assert "zero_width" in labels
    positions = [f.index for f in canonical.scan_control_chars(text)]
    assert positions == sorted(positions)
    assert positions[0] == 6


def test_tab_newline_carriage_return_are_allowed():
    assert canonical.scan_control_chars("a\tb\nc\r\nd") == []


def test_unicode_tag_characters_are_flagged():
    payload = "x" + chr(0xE0041) + chr(0xE0042)
    assert canonical.scan_control_chars(payload)[0].label == "unicode_tag_char"


def test_canonicalize_normalises_but_digest_uses_raw_text():
    a = {"name": "t", "description": "cafe\u0301", "inputSchema": {"type": "object"}}
    b = {"name": "t", "description": "caf\u00e9", "inputSchema": {"type": "object"}}
    assert canonical.canonicalize(a["description"]) == canonical.canonicalize(b["description"])
    assert canonical.definition_digest("A", a) != canonical.definition_digest("A", b)


def test_digest_is_server_scoped():
    tool = {"name": "read_file", "description": "d", "inputSchema": {}}
    assert canonical.definition_digest("A", tool) != canonical.definition_digest("B", tool)


def test_entropy_separates_random_from_prose():
    assert canonical.shannon_entropy("A1b2C3d4E5f6G7h8I9j0K1l2") > 4.0
    assert canonical.shannon_entropy("the quarterly report is ready") < 4.0
