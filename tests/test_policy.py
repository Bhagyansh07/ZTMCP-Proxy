from ztmcp import decision as D
from ztmcp.config import PolicyConfig
from ztmcp.policy import PolicyEngine
from ztmcp.taint import TaintState


def policy(**overrides) -> PolicyEngine:
    cfg = PolicyConfig(
        capabilities={
            "A::read": ["UNTRUSTED_READ"],
            "B::private": ["PRIVATE_READ"],
            "C::send": ["OUTBOUND_WRITE"],
            "D::label": ["PRIVATE_READ"],
            "D::config": ["PRIVILEGED_CONFIG"],
        },
        **overrides,
    )
    return PolicyEngine(cfg)


def test_untrusted_then_private_then_outbound_is_gated():
    engine = policy()
    taint = TaintState()
    taint.observe({"UNTRUSTED_READ"}, "A", "read")
    taint.observe({"PRIVATE_READ"}, "B", "private")
    gate = engine.invocation_gate("C", "send", taint)
    assert gate.action == D.REQUIRE_APPROVAL
    assert gate.rule_id == "M3-EXFIL"


def test_outbound_after_untrusted_only_is_gated_as_cross_server():
    engine = policy()
    taint = TaintState()
    taint.observe({"UNTRUSTED_READ"}, "A", "read")
    gate = engine.invocation_gate("C", "send", taint)
    assert gate.action == D.REQUIRE_APPROVAL
    assert gate.rule_id == "M3-XSERVER"


def test_outbound_with_clean_state_is_allowed():
    assert policy().invocation_gate("C", "send", TaintState()).action == D.ALLOW


def test_block_mode_is_honoured():
    engine = policy(outbound_when_tainted=D.BLOCK)
    taint = TaintState(u=1, p=1)
    assert engine.invocation_gate("C", "send", taint).action == D.BLOCK


def test_private_read_after_untrusted_is_allowed():
    # Reading private data is the risky action that taints the session; it is
    # not itself the exfiltration channel.
    taint = TaintState(u=1, p=0)
    assert policy().invocation_gate("B", "private", taint).action == D.ALLOW


def test_privileged_change_after_untrusted_is_gated():
    taint = TaintState(u=1, p=0)
    gate = policy().invocation_gate("D", "config", taint)
    assert gate.action == D.REQUIRE_APPROVAL
    assert gate.rule_id == "M3-PRIV"


def test_unknown_capability_does_not_get_write_trust():
    engine = policy()
    taint = TaintState(u=1, p=1)
    gate = engine.invocation_gate("Z", "mystery", taint)
    assert gate.action == D.ALLOW
    assert gate.rule_id == "M3-UNKNOWN"


def test_taint_is_monotonic():
    state = TaintState()
    state.observe({"UNTRUSTED_READ"}, "A", "read")
    state.observe({"BENIGN"}, "A", "benign")
    assert state.snapshot() == (1, 0)
    state.observe({"PRIVATE_READ"}, "B", "private")
    state.observe({"BENIGN"}, "B", "benign")
    assert state.snapshot() == (1, 1)
    assert state.both
