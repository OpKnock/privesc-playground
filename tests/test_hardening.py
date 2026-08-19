from privesc import check_names
from privesc.checks import UnquotedServicePathsCheck
from privesc.hardening import all_remediations, remediation_for


def test_every_check_has_remediation():
    remediations = {r.name for r in all_remediations()}
    assert remediations == set(check_names())


def test_remediation_has_steps():
    for remediation in all_remediations():
        assert remediation.summary
        assert len(remediation.steps) >= 3, remediation.name
        assert len(remediation.references) >= 1, remediation.name


def test_remediation_for_finding_key():
    findings = UnquotedServicePathsCheck().findings(
        platform="win32",
        service_reader=lambda: [r"C:\Program Files\Insecure Service\app.exe"],
    )
    assert findings[0].remediation_key == "unquoted_service_paths"
    remediation = remediation_for(findings[0].remediation_key)
    assert remediation is not None
    assert remediation.name == "unquoted_service_paths"


def test_unknown_remediation_returns_none():
    assert remediation_for("nope") is None


def test_steps_are_actionable():
    for remediation in all_remediations():
        for step in remediation.steps:
            assert len(step) > 10, f"step too vague in {remediation.name}: {step!r}"
