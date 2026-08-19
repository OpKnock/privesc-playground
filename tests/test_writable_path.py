import os
import pytest

from privesc.checks import WritablePathCheck


def make_mode_fn(mapping):
    def mode_fn(path):
        return mapping.get(str(path), 0o755)
    return mode_fn


def test_world_writable_path_directory(tmp_path):
    writable = tmp_path / "bin"
    writable.mkdir()
    findings = WritablePathCheck().run(
        root=tmp_path,
        platform="linux",
        path_env=str(writable) + os.pathsep + "/usr/bin",
        mode_fn=make_mode_fn({str(writable): 0o777}),
    )
    assert any("World-writable" in f.title for f in findings)
    assert all(f.severity == "high" for f in findings if "World-writable" in f.title)


def test_secure_path_directory_no_findings(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    findings = WritablePathCheck().run(
        root=tmp_path,
        platform="linux",
        path_env=str(bin_dir),
        mode_fn=make_mode_fn({str(bin_dir): 0o755}),
    )
    assert findings == []


def test_empty_path_entry_is_flagged(tmp_path):
    findings = WritablePathCheck().run(
        root=tmp_path,
        platform="linux",
        path_env="/usr/bin" + os.pathsep + "",
    )
    assert any("Current directory" in f.title and f.severity == "high" for f in findings)


def test_missing_directory_ignored(tmp_path):
    findings = WritablePathCheck().run(
        root=tmp_path,
        platform="linux",
        path_env=str(tmp_path / "does-not-exist"),
    )
    assert findings == []


def test_windows_branch_only_flags_empty_entry(tmp_path):
    writable = tmp_path / "bin"
    writable.mkdir()
    findings = WritablePathCheck().run(
        root=tmp_path,
        platform="win32",
        path_env=str(writable) + os.pathsep + "",
    )
    assert len(findings) == 1
    assert "Current directory" in findings[0].title
