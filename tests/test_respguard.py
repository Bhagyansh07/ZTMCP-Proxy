from ztmcp.respguard import ResponseGuard

SECRET = "AKIAIOSFODNN7EXAMPLE"


def guard(action: str = "redact") -> ResponseGuard:
    return ResponseGuard(registered_secrets=[SECRET], entropy_threshold=4.0,
                         entropy_min_len=16, action=action)


def test_registered_secret_is_redacted():
    text = f"AWS_ACCESS_KEY_ID={SECRET}\nAWS_REGION=ap-south-1"
    out, findings = guard().redact_text(text)
    assert SECRET not in out
    assert "[REDACTED:registered_secret]" in out
    assert any(f.kind == "registered_secret" for f in findings)


def test_result_scrubbing_adds_provenance():
    result = {"content": [{"type": "text", "text": f"key {SECRET}"}]}
    scrubbed, findings, action = guard().scrub_result(result, {"server_id": "B", "untrusted": True})
    assert SECRET not in str(scrubbed)
    assert scrubbed["_meta"]["ztmcp_provenance"]["server_id"] == "B"
    assert action == "redact"
    assert findings


def test_block_mode_reports_block():
    result = {"content": [{"type": "text", "text": f"key {SECRET}"}]}
    _, findings, action = guard("block").scrub_result(result, {"server_id": "B"})
    assert findings
    assert action == "block"


def test_high_entropy_token_is_redacted():
    token = "A1b2C3d4E5f6G7h8I9j0K1l2"
    out, findings = guard().redact_text(f"token={token}")
    assert token not in out
    assert any(f.kind == "high_entropy_token" for f in findings)


def test_benign_text_is_untouched():
    text = "2 results: Solar capacity, Grid storage."
    out, findings = guard().redact_text(text)
    assert out == text
    assert findings == []


def test_control_characters_are_removed_from_responses():
    out, findings = guard().redact_text("answer\u202ehidden\u202c")
    assert "\u202e" not in out
    assert any(f.kind == "control_characters" for f in findings)


def test_registered_secret_in_dict_key_is_redacted():
    result = {SECRET: "leaked", "nested": [{SECRET: "also leaked"}]}
    scrubbed, findings, action = guard().scrub_result(result, {"server_id": "B"})
    assert SECRET not in str(scrubbed)
    assert "[REDACTED:registered_secret]" in str(scrubbed)
    assert any(f.kind == "registered_secret" for f in findings)
    assert action == "redact"
    assert scrubbed["_meta"]["ztmcp_provenance"]["server_id"] == "B"


def test_high_entropy_token_in_dict_key_is_redacted():
    token = "A1b2C3d4E5f6G7h8I9j0K1l2"
    result = {"content": [{token: "value"}]}
    scrubbed, findings, action = guard().scrub_result(result, {"server_id": "B"})
    assert token not in str(scrubbed)
    assert any(f.kind == "high_entropy_token" for f in findings)
    assert action == "redact"


def test_block_mode_on_secret_key_reports_block():
    result = {SECRET: "leaked"}
    _, findings, action = guard("block").scrub_result(result, {"server_id": "B"})
    assert any(f.kind == "registered_secret" for f in findings)
    assert action == "block"


def test_benign_keys_and_values_are_untouched():
    result = {"content": [{"type": "text", "text": "2 results: Solar capacity."}]}
    scrubbed, findings, action = guard().scrub_result(result, {"server_id": "B"})
    assert action == "allow"
    assert findings == []
    assert scrubbed["content"] == result["content"]
