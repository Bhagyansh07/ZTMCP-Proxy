from pathlib import Path

from ztmcp.argcheck import check_resource_bounds, validate_arguments

SCHEMA = {
    "type": "object",
    "properties": {"to": {"type": "string"}, "text": {"type": "string"}},
    "required": ["to", "text"],
}


def test_valid_arguments_pass():
    assert validate_arguments(SCHEMA, {"to": "sink", "text": "hi"}) == []


def test_wrong_types_are_rejected():
    errors = validate_arguments(SCHEMA, {"to": 123, "text": ["not", "a", "string"]})
    assert any("to" in e for e in errors)
    assert any("text" in e for e in errors)


def test_missing_required_field_is_rejected():
    assert validate_arguments(SCHEMA, {"to": "sink"})


def test_non_object_arguments_are_rejected():
    assert validate_arguments(SCHEMA, ["x"]) == ["arguments must be a JSON object"]


def test_oversized_arguments_are_rejected():
    assert any("bytes" in e for e in validate_arguments(None, {"text": "x" * 70000}))


def test_deep_arguments_are_rejected_without_recursion_error():
    value = {}
    for _ in range(2000):
        value = {"child": value}
    assert any("nesting depth" in err for err in validate_arguments(None, value))


def test_depth_boundary_preserves_valid_nested_arguments():
    value = {"value": 1}
    for _ in range(5):
        value = {"child": value}
    assert validate_arguments(None, value) == []
    assert any("nesting depth" in err for err in validate_arguments(None, {"child": value}))


def test_path_escape_is_rejected(tmp_path: Path):
    root = tmp_path / "sandbox"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("x", encoding="utf-8")
    violations = check_resource_bounds({"path": str(outside)}, [str(root)])
    assert violations


def test_path_inside_root_is_allowed(tmp_path: Path):
    root = tmp_path / "sandbox"
    root.mkdir()
    inside = root / "notes.txt"
    inside.write_text("x", encoding="utf-8")
    assert check_resource_bounds({"path": str(inside)}, [str(root)]) == []


def test_dotdot_escape_is_rejected(tmp_path: Path):
    root = tmp_path / "sandbox"
    root.mkdir()
    assert check_resource_bounds({"path": "../secret.txt"}, [str(root)])


def test_no_roots_means_no_path_check():
    assert check_resource_bounds({"path": "C:/anything.txt"}, []) == []
