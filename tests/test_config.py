from ztmcp.config import PRESETS, Modules


def test_baselines_only_differ_by_proxy_configuration():
    assert PRESETS["B0"]["proxy"] is False
    for cid in ["B1", "B2", "B3", "A_NO_SCAN", "A_NO_PIN", "A_NO_TAINT", "A_NO_M4"]:
        assert PRESETS[cid]["proxy"] is True


def test_b3_enables_every_module():
    modules = PRESETS["B3"]["modules"]
    assert modules == Modules(True, True, True, True, True, True, True, True)


def test_each_ablation_removes_exactly_one_group():
    assert PRESETS["A_NO_SCAN"]["modules"].scan is False
    assert PRESETS["A_NO_SCAN"]["modules"].aggregate_scan is False
    assert PRESETS["A_NO_PIN"]["modules"].pin is False
    assert PRESETS["A_NO_PIN"]["modules"].namespace is False
    assert PRESETS["A_NO_TAINT"]["modules"].taint is False
    assert PRESETS["A_NO_M4"]["modules"].args is False
    assert PRESETS["A_NO_M4"]["modules"].response is False
    assert PRESETS["A_NO_M4"]["modules"].approval is False


def test_b2_is_pinning_and_namespace_only():
    modules = PRESETS["B2"]["modules"]
    assert modules.pin and modules.namespace
    assert not (modules.scan or modules.taint or modules.args or modules.response or modules.approval)
