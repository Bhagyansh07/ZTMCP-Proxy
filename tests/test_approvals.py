import time

from ztmcp.approvals import ApprovalBroker


def test_issues_and_consumes_once():
    broker = ApprovalBroker(ttl_seconds=30)
    token, ttl = broker.issue("C::send", {"text": "hi"})
    assert ttl == 30
    assert broker.consume(token, "C::send", {"text": "hi"}) == "ok"
    assert broker.consume(token, "C::send", {"text": "hi"}) == "used"


def test_token_is_bound_to_the_call():
    broker = ApprovalBroker()
    token, _ = broker.issue("C::send", {"text": "hi"})
    assert broker.consume(token, "C::send", {"text": "changed"}) == "mismatch"
    assert broker.consume(token, "C::other", {"text": "hi"}) == "mismatch"


def test_unknown_and_denied_tokens():
    broker = ApprovalBroker()
    assert broker.consume("apv_nope", "C::send", {}) == "unknown"
    token, _ = broker.issue("C::send", {})
    broker.record_decision(token, "deny")
    assert broker.consume(token, "C::send", {}) == "denied"


def test_expired_token():
    broker = ApprovalBroker(ttl_seconds=0)
    token, _ = broker.issue("C::send", {})
    time.sleep(0.01)
    assert broker.consume(token, "C::send", {}) == "expired"
