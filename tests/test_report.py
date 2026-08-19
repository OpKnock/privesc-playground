import json

from privesc.checks import Finding
from privesc.demo import DemoResult
from privesc.report import Report


def make_findings():
    return [
        Finding(check="writable_path", severity="high", title="World-writable directory in PATH", description="desc", evidence="/usr/bin"),
        Finding(check="credential_files", severity="high", title="Accessible credential file", description="desc2", evidence="~/.ssh/id_rsa"),
        Finding(check="sudo_tools", severity="info", title="sudo installed", description="desc3"),
    ]


def make_demos():
    return [
        DemoResult(name="writable_path", summary="PATH hijacking", steps=["a", "b"], success=True),
        DemoResult(name="sudo_tool", summary="Env abuse", steps=["c"], success=False),
    ]


def test_summary_counts():
    report = Report(make_findings())
    assert report.summary()["high"] == 2
    assert report.summary()["info"] == 1
    assert report.summary()["critical"] == 0


def test_markdown_sections():
    report = Report(make_findings(), demos=make_demos())
    md = report.to_markdown()
    assert "# Privilege Escalation Audit Report" in md
    assert "## Summary" in md
    assert "## Findings" in md
    assert "## Sandboxed Demos" in md
    assert "| high | 2 |" in md
    assert "[high] World-writable directory in PATH" in md
    assert "### writable_path (success)" in md


def test_markdown_empty_report():
    md = Report([]).to_markdown()
    assert "| info | 0 |" in md
    assert "## Findings" not in md or "### " not in md


def test_json_roundtrip():
    report = Report(make_findings(), demos=make_demos())
    data = json.loads(report.to_json())
    assert len(data["findings"]) == 3
    assert data["summary"]["high"] == 2
    assert data["demos"][0]["success"] is True
    assert data["host"]["hostname"]


def test_text_report():
    text = Report(make_findings(), demos=make_demos()).to_text()
    assert "Privilege Escalation Audit Report" in text
    assert "[HIGH] World-writable directory in PATH" in text
    assert "[DEMO] writable_path: success" in text


def test_invalid_severity_rejected():
    try:
        Finding(check="x", severity="ultra", title="t", description="d")
        raised = False
    except ValueError:
        raised = True
    assert raised


def test_finding_remediation_key_default():
    finding = Finding(check="writable_path", severity="low", title="t", description="d")
    assert finding.remediation_key == ""
    report = Report([finding])
    assert report.to_dict()["findings"][0]["remediation_key"] == ""
