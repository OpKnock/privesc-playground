import pytest

from privesc import demo_names, run_demo, run_demos
from privesc.demo import DEMOS


@pytest.mark.parametrize("name", demo_names())
def test_demo_runs_in_sandbox_and_succeeds(tmp_path, name):
    result = run_demo(name, root=tmp_path)
    assert result.success, f"demo {name} did not succeed:\n{result.describe()}"
    assert result.name == name
    assert len(result.steps) >= 3

    sandbox = str(tmp_path)
    for value in result.artifacts.values():
        for item in value if isinstance(value, list) else [value]:
            text = str(item)
            looks_like_path = (
                text.startswith("/")
                or text.startswith("\\")
                or (len(text) > 1 and text[1] == ":")
            )
            if looks_like_path:
                assert sandbox in text, f"artifact escaped sandbox: {text}"


def test_unknown_demo_raises(tmp_path):
    with pytest.raises(KeyError):
        run_demo("does_not_exist", root=tmp_path)


def test_run_demos_runs_all(tmp_path):
    results = run_demos(root=tmp_path)
    assert len(results) == len(demo_names())
    assert all(r.success for r in results)


def test_demo_names_sorted():
    names = demo_names()
    assert names == sorted(names)


def test_demo_registry_complete():
    assert set(demo_names()) == {"credential_file", "sudo_tool", "unquoted_service_path", "weak_permissions", "writable_path"}


def test_writable_path_demo_actually_hijacks(tmp_path):
    result = run_demo("writable_path", root=tmp_path)
    assert "ATTACKER_HIJACK_EXECUTED" in result.artifacts["output"]
    assert (tmp_path / "attacker_bin").is_dir()
    assert result.artifacts["attacker_bin"].startswith(str(tmp_path))


def test_unquoted_demo_planted_binary_wins(tmp_path):
    result = run_demo("unquoted_service_path", root=tmp_path)
    assert result.artifacts["existing"] == [str(tmp_path / "Program Files" / "Insecure.exe")]


def test_credential_demo_reads_key(tmp_path):
    result = run_demo("credential_file", root=tmp_path)
    assert result.artifacts["key"].startswith(str(tmp_path))
    assert result.artifacts["world_readable"] is True
