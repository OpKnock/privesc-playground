from pathlib import Path

from privesc.checks import CredentialFilesCheck


def make_mode_fn(mapping):
    def mode_fn(path):
        return mapping.get(str(path), 0o755)
    return mode_fn


def test_world_readable_ssh_key_flagged(tmp_path):
    home = tmp_path / "home"
    key = home / ".ssh" / "id_rsa"
    key.parent.mkdir(parents=True)
    key.write_text("secret")
    findings = CredentialFilesCheck().run(
        root=tmp_path,
        home="home",
        platform="linux",
        mode_fn=make_mode_fn({str(key): 0o644}),
    )
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "id_rsa" in findings[0].title


def test_private_ssh_key_not_flagged(tmp_path):
    home = tmp_path / "home"
    key = home / ".ssh" / "id_rsa"
    key.parent.mkdir(parents=True)
    key.write_text("secret")
    findings = CredentialFilesCheck().run(
        root=tmp_path,
        home="home",
        platform="linux",
        mode_fn=make_mode_fn({str(key): 0o600}),
    )
    assert findings == []


def test_netrc_flagged(tmp_path):
    home = tmp_path / "home"
    netrc = home / ".netrc"
    netrc.parent.mkdir(parents=True)
    netrc.write_text("machine x login y password z")
    findings = CredentialFilesCheck().run(
        root=tmp_path,
        home="home",
        platform="linux",
        mode_fn=make_mode_fn({str(netrc): 0o644}),
    )
    assert any(f.severity == "high" and ".netrc" in f.title for f in findings)


def test_group_readable_counts(tmp_path):
    home = tmp_path / "home"
    pgpass = home / ".pgpass"
    pgpass.parent.mkdir(parents=True)
    pgpass.write_text("localhost:*:user:pass")
    findings = CredentialFilesCheck().run(
        root=tmp_path,
        home="home",
        platform="linux",
        mode_fn=make_mode_fn({str(pgpass): 0o640}),
    )
    assert len(findings) == 1


def test_absent_credentials_no_findings(tmp_path):
    (tmp_path / "home").mkdir()
    findings = CredentialFilesCheck().run(root=tmp_path, home="home", platform="linux")
    assert findings == []


def test_windows_branch_reports_presence(tmp_path):
    home = tmp_path / "home"
    key = home / ".aws" / "credentials"
    key.parent.mkdir(parents=True)
    key.write_text("aws_access_key_id=FAKE")
    findings = CredentialFilesCheck().run(
        root=tmp_path,
        home="home",
        platform="win32",
    )
    assert len(findings) == 1
    assert findings[0].severity == "high"


def test_default_home_is_used(tmp_path, monkeypatch):
    home = tmp_path / "fakehome"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "id_ed25519").write_text("secret")
    monkeypatch.setattr(Path, "home", lambda: home)
    findings = CredentialFilesCheck().run(platform="linux", mode_fn=make_mode_fn({str(home / ".ssh" / "id_ed25519"): 0o644}))
    assert any("id_ed25519" in f.title for f in findings)
