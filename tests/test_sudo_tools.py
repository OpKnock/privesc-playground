from privesc.checks import SudoToolsCheck


def fake_resolver(sandbox_bin, tools):
    def resolver(tool):
        if tool in tools:
            return str(sandbox_bin / tool)
        return None
    return resolver


def fake_runner(versions):
    def runner(command):
        tool = str(command[0]).replace("\\", "/").rsplit("/", 1)[-1]
        version = versions.get(tool, "unknown version 9.9.9")
        return 0, version
    return runner


def test_vulnerable_sudo_version_flagged(tmp_path):
    findings = SudoToolsCheck().run(
        platform="linux",
        tool_resolver=fake_resolver(tmp_path, ["sudo"]),
        runner=fake_runner({"sudo": "Sudo version 1.8.31"}),
    )
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "CVE-2021-3156" in findings[0].evidence


def test_patched_sudo_version_info_only(tmp_path):
    findings = SudoToolsCheck().run(
        platform="linux",
        tool_resolver=fake_resolver(tmp_path, ["sudo"]),
        runner=fake_runner({"sudo": "Sudo version 1.9.13p3"}),
    )
    assert len(findings) == 1
    assert findings[0].severity == "info"


def test_sudo_editor_cve_window(tmp_path):
    findings = SudoToolsCheck().run(
        platform="linux",
        tool_resolver=fake_resolver(tmp_path, ["sudo"]),
        runner=fake_runner({"sudo": "Sudo version 1.9.11p2"}),
    )
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "CVE-2023-22809" in findings[0].evidence


def test_pkexec_pwnkit(tmp_path):
    findings = SudoToolsCheck().run(
        platform="linux",
        tool_resolver=fake_resolver(tmp_path, ["pkexec"]),
        runner=fake_runner({"pkexec": "pkexec version 0.105"}),
    )
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "CVE-2021-4034" in findings[0].evidence


def test_missing_tools_no_findings(tmp_path):
    findings = SudoToolsCheck().run(
        platform="linux",
        tool_resolver=lambda tool: None,
        runner=fake_runner({}),
    )
    assert findings == []


def test_windows_checks_runas(tmp_path):
    findings = SudoToolsCheck().run(
        platform="win32",
        tool_resolver=fake_resolver(tmp_path, ["runas"]),
        runner=fake_runner({"runas": "RunAs: invalid option"}),
    )
    assert len(findings) == 1
    assert findings[0].severity == "info"


def test_version_range_boundaries():
    check = SudoToolsCheck()
    assert check._version_in_range("1.9.5p2", "1.8.0", "1.9.5p1") is False
    assert check._version_in_range("1.9.5p1", "1.8.0", "1.9.5p1") is True
    assert check._version_in_range("1.8.0", "1.8.0", "1.9.5p1") is True
    assert check._version_in_range("1.9.6", "1.9.6", "1.9.11p2") is True
