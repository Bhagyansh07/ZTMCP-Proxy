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


def test_redacted_dict_key_collision_preserves_both_values():
    other_secret = "AKIAEXAMPLEOTHERKEY1"
    g = ResponseGuard(registered_secrets=[SECRET, other_secret])
    result = {SECRET: "first", other_secret: "second"}
    scrubbed, findings, action = g.scrub_result(result, {"server_id": "B"})
    assert SECRET not in str(scrubbed)
    assert other_secret not in str(scrubbed)
    assert action == "redact"
    assert any(f.kind == "registered_secret" for f in findings)
    values = sorted(v for k, v in scrubbed.items() if isinstance(k, str) and k.startswith("[REDACTED:"))
    assert values == ["first", "second"]


def test_redacted_key_collision_with_existing_marker_preserves_both_values():
    marker = "[REDACTED:registered_secret]"
    result = {SECRET: "secret value", marker: "benign value"}
    scrubbed, _, action = guard().scrub_result(result, {"server_id": "B"})
    assert SECRET not in str(scrubbed)
    assert action == "redact"
    redacted_values = [
        v for k, v in scrubbed.items() if isinstance(k, str) and k.startswith("[REDACTED:")
    ]
    assert sorted(redacted_values) == ["benign value", "secret value"]


def test_redacted_key_collision_avoids_preexisting_disambiguated_marker():
    marker = "[REDACTED:registered_secret]"
    other_secret = "AKIAEXAMPLEOTHERKEY1"
    g = ResponseGuard(registered_secrets=[SECRET, other_secret])
    result = {
        marker: "original",
        f"{marker}#2": "reserved",
        SECRET: "first",
        other_secret: "second",
    }
    scrubbed, _, _ = g.scrub_result(result, {"server_id": "B"})
    values = sorted(v for k, v in scrubbed.items() if isinstance(k, str) and k.startswith("[REDACTED:"))
    assert values == ["first", "original", "reserved", "second"]
    assert len(values) == 4


def test_nested_high_entropy_key_collisions_preserve_all_values():
    first = "A1b2C3d4E5f6G7h8I9j0K1l2"
    second = "Z9y8X7w6V5u4T3s2R1q0P9o8"
    result = {"content": [{first: 1, second: 2}]}
    scrubbed, findings, action = guard().scrub_result(result, {"server_id": "B"})
    assert first not in str(scrubbed)
    assert second not in str(scrubbed)
    assert action == "redact"
    assert any(f.kind == "high_entropy_token" for f in findings)
    assert sorted(scrubbed["content"][0].values()) == [1, 2]


def test_block_mode_on_colliding_keys_reports_block():
    other_secret = "AKIAEXAMPLEOTHERKEY1"
    g = ResponseGuard(registered_secrets=[SECRET, other_secret], action="block")
    _, findings, action = g.scrub_result({SECRET: "first", other_secret: "second"}, {"server_id": "B"})
    assert action == "block"
    assert len(findings) >= 2
