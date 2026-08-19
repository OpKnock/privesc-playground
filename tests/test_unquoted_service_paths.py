from privesc.checks import UnquotedServicePathsCheck, is_unquoted, unquoted_candidates


def test_is_unquoted():
    assert is_unquoted(r"C:\Program Files\App\svc.exe")
    assert is_unquoted(r"C:\Program Files\svc.exe")
    assert not is_unquoted(r"C:\Windows\system32\svc.exe")
    assert not is_unquoted(r'"C:\Program Files\App\svc.exe"')
    assert not is_unquoted("")
    assert not is_unquoted(r"C:\Program Files\App\svc.dll")


def test_unquoted_candidates():
    path = r"C:\Program Files\Insecure Service\app.exe"
    candidates = unquoted_candidates(path)
    assert candidates == [
        r"C:\Program.exe",
        r"C:\Program Files\Insecure.exe",
    ]


def test_unquoted_candidates_no_spaces():
    assert unquoted_candidates(r"C:\Windows\system32\svc.exe") == []


def test_check_finds_unquoted_from_reader():
    reader = lambda: [
        r"C:\Program Files\Insecure Service\app.exe",
        r'"C:\Quoted\app.exe"',
        r"C:\Windows\system32\clean.exe",
    ]
    findings = UnquotedServicePathsCheck().run(platform="win32", service_reader=reader)
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "Program.exe" in findings[0].evidence
    assert "unquoted" in findings[0].title.lower()


def test_check_skips_on_posix(tmp_path):
    findings = UnquotedServicePathsCheck().run(root=tmp_path, platform="linux")
    assert findings == []


def test_check_empty_reader_no_findings():
    findings = UnquotedServicePathsCheck().run(platform="win32", service_reader=lambda: [])
    assert findings == []
