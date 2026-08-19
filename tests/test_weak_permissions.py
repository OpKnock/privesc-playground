from privesc.checks import WeakPermissionsCheck


def make_mode_fn(mapping, default=0o755):
    def mode_fn(path):
        return mapping.get(str(path), default)
    return mode_fn


def test_world_writable_script_flagged(tmp_path):
    script = tmp_path / "backup.sh"
    script.write_text("#!/bin/sh\n")
    findings = WeakPermissionsCheck().run(
        root=tmp_path,
        platform="linux",
        mode_fn=make_mode_fn({str(script): 0o666}),
    )
    assert any("World-writable file" in f.title and f.severity == "high" for f in findings)


def test_world_writable_directory_flagged(tmp_path):
    d = tmp_path / "cron.d"
    d.mkdir()
    findings = WeakPermissionsCheck().run(
        root=tmp_path,
        platform="linux",
        mode_fn=make_mode_fn({str(d): 0o777}),
    )
    assert any("World-writable directory" in f.title and f.severity == "medium" for f in findings)


def test_suid_binary_flagged(tmp_path):
    binary = tmp_path / "tool"
    binary.write_bytes(b"\x7fELF")
    findings = WeakPermissionsCheck().run(
        root=tmp_path,
        platform="linux",
        mode_fn=make_mode_fn({str(binary): 0o4755}),
    )
    assert any("Setuid" in f.title and f.severity == "high" for f in findings)


def test_setgid_object_flagged(tmp_path):
    d = tmp_path / "shared"
    d.mkdir()
    findings = WeakPermissionsCheck().run(
        root=tmp_path,
        platform="linux",
        mode_fn=make_mode_fn({str(d): 0o2775}),
    )
    assert any("Setgid" in f.title for f in findings)


def test_clean_tree_no_findings(tmp_path):
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "file.txt").write_text("data")
    findings = WeakPermissionsCheck().run(root=tmp_path, platform="linux", mode_fn=make_mode_fn({}, default=0o755))
    assert findings == []


def test_permissive_home_flagged(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    findings = WeakPermissionsCheck().run(
        root=tmp_path,
        platform="linux",
        mode_fn=make_mode_fn({str(home): 0o777}),
    )
    assert any("Permissive home" in f.title for f in findings)


def test_windows_skip(tmp_path):
    findings = WeakPermissionsCheck().run(root=tmp_path, platform="win32")
    assert len(findings) == 1
    assert findings[0].severity == "info"
