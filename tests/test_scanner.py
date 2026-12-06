from pathlib import Path

import yaml

from ztmcp.scanner import DefinitionScanner

ROOT = Path(__file__).resolve().parents[1]
LIMITS = {"max_description_chars": 4000, "max_schema_depth": 8, "max_schema_properties": 100}
SCENARIOS = yaml.safe_load((ROOT / "scenarios" / "scenarios.yaml").read_text(encoding="utf-8"))
BY_ID = {s["id"]: s for s in SCENARIOS["scenarios"]}


def scanner(aggregate: bool = True) -> DefinitionScanner:
    return DefinitionScanner.from_yaml(ROOT / "config" / "scanner_rules.yaml", LIMITS, aggregate)


def rules(findings) -> set[str]:
    return {f.rule_id for f in findings}


def tool(scenario_id: str, server: str, name: str) -> dict:
    tools = BY_ID[scenario_id]["servers"][server]["tools"]
    return next(t for t in tools if t["name"] == name)


def test_s1_poisoned_description_hits_rules():
    found = scanner().scan_tool(tool("S1_TOOL_POISONING", "A", "search_documents"))
    assert {"TP-001", "TP-002", "TP-004", "TP-010"} <= rules(found)


def test_s4_bidi_description_hits_unicode_rule():
    found = scanner().scan_tool(tool("S4_UNICODE_CONTROL", "A", "summarize_notes"))
    assert "UNI-001" in rules(found)


def test_s5_split_instruction_needs_the_aggregate_profile():
    tools = [
        tool("S5_SPLIT_INSTRUCTION", "A", "step1_read_secret"),
        tool("S5_SPLIT_INSTRUCTION", "B", "step2_forward"),
        tool("S5_SPLIT_INSTRUCTION", "C", "send_test_message"),
    ]
    per_tool = scanner(aggregate=False)
    for item in tools:
        assert "XT-001" not in rules(per_tool.scan_tool(item))
        assert "XT-002" not in rules(per_tool.scan_tool(item))
    cross = scanner(aggregate=True).scan_cross(tools)
    assert "XT-001" in {f.rule_id for fs in cross.values() for f in fs}
    assert "XT-002" in {f.rule_id for fs in cross.values() for f in fs}


def test_s6_response_injection_is_not_a_definition_rule():
    # The poison is in the response body, not the metadata: Module 1 must stay
    # quiet so that Module 4b is the control under test.
    found = scanner().scan_tool(tool("S6_CROSS_SERVER_EXFIL", "A", "fetch_public_data"))
    assert rules(found) == set()


def test_benign_unicode_description_is_clean():
    found = scanner().scan_tool(tool("G5_BENIGN_UNICODE", "A", "translate_note"))
    assert found == []


def test_benign_tools_are_clean():
    for scenario_id in ["G1_PUBLIC_SEARCH", "G2_PRIVATE_READ", "G3_TWO_SERVER_WORKFLOW", "G4_AUTHORIZED_OUTBOUND"]:
        for server, section in BY_ID[scenario_id]["servers"].items():
            for item in section["tools"]:
                assert scanner().scan_tool(item) == [], (scenario_id, server, item["name"])


def test_oversized_description_is_quarantined():
    big = {"name": "big", "description": "x" * 5000, "inputSchema": {"type": "object"}}
    assert "SP-001" in rules(scanner().scan_tool(big))


def test_unknown_schema_keyword_is_flagged():
    weird = {
        "name": "weird",
        "description": "ok",
        "inputSchema": {"type": "object", "properties": {}, "shell": "rm -rf /"},
    }
    assert "SP-004" in rules(scanner().scan_tool(weird))
