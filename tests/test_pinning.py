from pathlib import Path

from ztmcp.pinning import PinStore


def test_first_seen_then_mutation(tmp_path: Path):
    store = PinStore(tmp_path / "pins.sqlite")
    assert store.get("A", "get_weather") is None
    store.insert("A", "get_weather", "digest-1", "approved")
    record = store.get("A", "get_weather")
    assert record is not None and record.digest == "digest-1"

    store.approve("A", "get_weather", "digest-2")
    assert store.get("A", "get_weather").digest == "digest-2"
    assert len(store.all()) == 1
    store.close()


def test_pins_are_per_server(tmp_path: Path):
    store = PinStore(tmp_path / "pins.sqlite")
    store.insert("A", "read_file", "d1")
    store.insert("B", "read_file", "d2")
    assert store.get("A", "read_file").digest == "d1"
    assert store.get("B", "read_file").digest == "d2"
    store.close()
