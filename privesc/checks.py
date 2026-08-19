import os
import shutil
import subprocess
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path

SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass(frozen=True)
class Finding:
    check: str
    severity: str
    title: str
    description: str
    evidence: str = ""
    remediation_key: str = ""

    def __post_init__(self):
        if self.severity not in SEVERITIES:
            raise ValueError(f"invalid severity {self.severity!r}")


class Check(ABC):
    name: str

    @abstractmethod
    def run(self, root=None, platform=None, **kwargs):
        pass

    def findings(self, root=None, platform=None, **kwargs):
        result = self.run(root=root, platform=platform, **kwargs)
        for finding in result:
            if not finding.remediation_key:
                object.__setattr__(finding, "remediation_key", self.name)
        return result


def _mode(path, mode_fn):
    if mode_fn is not None:
        return mode_fn(Path(path)) & 0o7777
    try:
        return os.stat(path).st_mode & 0o7777
    except OSError:
        return 0


class WritablePathCheck(Check):
    name = "writable_path"

    def run(self, root=None, platform=None, path_env=None, mode_fn=None):
        if platform is None:
            platform = sys.platform
        if path_env is None:
            path_env = os.environ.get("PATH", "")

        parts = path_env.split(os.pathsep) if path_env else []
        findings = []

        for entry in parts:
            entry = entry.strip()
            if entry == "":
                findings.append(
                    Finding(
                        check=self.name,
                        severity="high",
                        title="Current directory present in PATH",
                        description=(
                            "An empty entry in PATH makes programs resolve against the "
                            "current working directory. If a privileged process is started "
                            "from an attacker-controlled directory, a planted binary with "
                            "the name of any tool it invokes will be executed instead."
                        ),
                        evidence="PATH contains an empty (current-directory) entry",
                    )
                )
                continue

            if platform == "win32":
                continue

            dirpath = Path(entry) if Path(entry).is_absolute() else Path(root, entry) if root else None
            if dirpath is None:
                continue
            if not dirpath.is_dir():
                continue
            mode = _mode(dirpath, mode_fn)
            owner = None
            try:
                owner = os.stat(dirpath).st_uid
            except OSError:
                pass
            getuid = getattr(os, "getuid", None)
            writable_by_all = mode & 0o002
            writable_by_owner_only = (
                owner is not None
                and getuid is not None
                and owner == getuid()
                and (mode & 0o200)
                and not (mode & 0o022)
            )

            if writable_by_all:
                findings.append(
                    Finding(
                        check=self.name,
                        severity="high",
                        title="World-writable directory in PATH",
                        description=(
                            "Any local user can drop binaries into this PATH directory. "
                            "A privileged process resolving a bare command name may pick "
                            "up an attacker-controlled program instead of the intended one."
                        ),
                        evidence=f"{entry} (mode {oct(mode)})",
                    )
                )
            elif writable_by_owner_only:
                findings.append(
                    Finding(
                        check=self.name,
                        severity="medium",
                        title="User-owned, private-writable directory in PATH",
                        description=(
                            "This PATH directory is writable only by its owner, so a "
                            "privately installed tool is safe against other local users. "
                            "It remains a risk if the owner account is ever compromised."
                        ),
                        evidence=f"{entry} (mode {oct(mode)})",
                    )
                )
        return findings


def unquoted_candidates(image_path):
    tokens = str(image_path).split(" ")
    candidates = []
    for i in range(1, len(tokens)):
        candidates.append(" ".join(tokens[:i]) + ".exe")
    return candidates


def is_unquoted(image_path):
    if not image_path:
        return False
    if image_path.startswith('"'):
        return False
    return " " in image_path and ".exe" in image_path.lower()


class UnquotedServicePathsCheck(Check):
    name = "unquoted_service_paths"

    def run(self, root=None, platform=None, service_reader=None, mode_fn=None):
        if platform is None:
            platform = sys.platform
        if service_reader is None:
            service_reader = _default_service_reader
        findings = []
        if platform != "win32":
            return findings

        for image_path in service_reader():
            if not is_unquoted(image_path):
                continue
            candidates = [c for c in unquoted_candidates(image_path) if c != image_path]
            findings.append(
                Finding(
                    check=self.name,
                    severity="high",
                    title="Unquoted service path",
                    description=(
                        "Windows resolves an unquoted service path from left to right, "
                        "trying each space-separated prefix as the executable. An attacker "
                        "who can create a directory/file earlier in the path can hijack "
                        "the service and run code with its privileges."
                    ),
                    evidence=f"{image_path} -> {', '.join(candidates)}",
                )
            )
        return findings


def _default_service_reader():
    if sys.platform != "win32":
        return []
    try:
        import winreg
    except ImportError:
        return []
    values = []
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services")
        for i in range(winreg.QueryInfoKey(key)[0]):
            try:
                sub = winreg.OpenKey(key, winreg.EnumKey(key, i))
                value, _ = winreg.QueryValueEx(sub, "ImagePath")
                values.append(value)
                winreg.CloseKey(sub)
            except OSError:
                continue
        winreg.CloseKey(key)
    except OSError:
        pass
    return values


CREDENTIAL_PATTERNS = [
    ".ssh/id_rsa",
    ".ssh/id_ed25519",
    ".ssh/id_ecdsa",
    ".netrc",
    ".npmrc",
    ".git-credentials",
    ".pgpass",
    ".aws/credentials",
    ".kube/config",
    ".docker/config.json",
]

CREDENTIAL_SEVERITY = {
    ".ssh/id_rsa": "high",
    ".ssh/id_ed25519": "high",
    ".ssh/id_ecdsa": "high",
    ".netrc": "high",
    ".git-credentials": "high",
    ".pgpass": "high",
    ".aws/credentials": "high",
    ".npmrc": "medium",
    ".kube/config": "medium",
    ".docker/config.json": "medium",
}


class CredentialFilesCheck(Check):
    name = "credential_files"

    def run(self, root=None, platform=None, home=None, mode_fn=None):
        if platform is None:
            platform = sys.platform
        if home is None:
            home = Path.home()
        base = Path(home) if root is None else Path(root, home)
        findings = []

        for rel in CREDENTIAL_PATTERNS:
            candidate = Path(base, rel)
            if not candidate.is_file():
                continue
            severity = CREDENTIAL_SEVERITY.get(rel, "medium")
            mode = _mode(candidate, mode_fn)
            if platform != "win32":
                world_readable = bool(mode & 0o004)
                group_readable = bool(mode & 0o040)
                if world_readable or group_readable:
                    findings.append(
                        Finding(
                            check=self.name,
                            severity=severity,
                            title=f"Accessible credential file: {rel}",
                            description=(
                                "This file holds secrets and is readable by other local "
                                "users. An attacker who can read it can reuse the stored "
                                "credentials (SSH keys, API tokens, passwords)."
                            ),
                            evidence=f"{candidate} (mode {oct(mode)})",
                        )
                    )
            else:
                findings.append(
                    Finding(
                        check=self.name,
                        severity=severity,
                        title=f"Credential file present: {rel}",
                        description=(
                            "This file holds secrets. On Windows, access control is "
                            "enforced by ACLs; verify the file is not inherited to "
                            "'Users' or 'Everyone'."
                        ),
                        evidence=str(candidate),
                    )
                )
        return findings


class WeakPermissionsCheck(Check):
    name = "weak_permissions"

    def run(self, root=None, platform=None, mode_fn=None):
        if platform is None:
            platform = sys.platform
        if root is None:
            root = Path.cwd()
        if platform == "win32":
            return [
                Finding(
                    check=self.name,
                    severity="info",
                    title="Permission scan skipped on Windows",
                    description=(
                        "POSIX mode-bit analysis does not reflect Windows ACLs. "
                        "Use icacls or a Windows-native ACL scanner for this platform."
                    ),
                    evidence="platform=win32",
                )
            ]

        base = Path(root)
        findings = []
        for path in sorted(base.rglob("*")):
            if path.is_symlink():
                continue
            mode = _mode(path, mode_fn)
            if mode == 0:
                continue
            if mode & 0o002:
                kind = "file" if path.is_file() else "directory"
                findings.append(
                    Finding(
                        check=self.name,
                        severity="high" if path.is_file() else "medium",
                        title=f"World-writable {kind}: {path.relative_to(base)}",
                        description=(
                            "Any local user can modify this object. If a privileged "
                            "process executes or reads it, the attacker controls its "
                            "content."
                        ),
                        evidence=f"{path} (mode {oct(mode)})",
                    )
                )
            if mode & 0o4000:
                findings.append(
                    Finding(
                        check=self.name,
                        severity="high",
                        title=f"Setuid binary: {path.relative_to(base)}",
                        description=(
                            "The file runs with the privileges of its owner. A known "
                            "exploitable setuid binary, or one that is writable, "
                            "directly yields privilege escalation."
                        ),
                        evidence=f"{path} (mode {oct(mode)})",
                    )
                )
            elif mode & 0o2000:
                findings.append(
                    Finding(
                        check=self.name,
                        severity="medium",
                        title=f"Setgid object: {path.relative_to(base)}",
                        description="The object runs with its group's privileges.",
                        evidence=f"{path} (mode {oct(mode)})",
                    )
                )

        home_mode = _mode(Path(base, "home"), mode_fn) or _mode(Path(base, "root_home"), mode_fn)
        if home_mode and home_mode > 0o755:
            findings.append(
                Finding(
                    check=self.name,
                    severity="medium",
                    title="Permissive home directory",
                    description=(
                        "A home directory readable or writable by others leaks personal "
                        "files and allows tampering with dotfiles that shells load."
                    ),
                    evidence=f"mode {oct(home_mode)}",
                )
            )
        return findings


class SudoToolsCheck(Check):
    name = "sudo_tools"

    ADVISORIES = {
        "sudo": [
            (("1.8.0", "1.9.5p1"), ["CVE-2021-3156 Baron Samedit heap overflow (sudoedit)"]),
            (("1.9.6", "1.9.11p2"), ["CVE-2023-22809 SUDO_EDITOR arbitrary file write"]),
        ],
        "pkexec": [
            (("0.0.0", "0.120"), ["CVE-2021-4034 PwnKit privilege escalation"]),
        ],
    }

    def run(self, root=None, platform=None, tool_resolver=None, runner=None, path_env=None):
        if platform is None:
            platform = sys.platform
        if tool_resolver is None:
            def tool_resolver(tool):
                return shutil.which(tool)
        if runner is None:
            def runner(command):
                try:
                    proc = subprocess.run(
                        command, capture_output=True, text=True, timeout=10,
                        env={"PATH": path_env} if path_env else None,
                    )
                    return proc.returncode, proc.stdout
                except (OSError, subprocess.TimeoutExpired):
                    return 1, ""

        tools = ["sudo", "doas", "su", "pkexec", "runuser"] if platform != "win32" else ["runas"]
        findings = []

        for tool in tools:
            resolved = tool_resolver(tool)
            if not resolved:
                continue
            version = ""
            for flag in ("--version", "-V"):
                code, out = runner([resolved, flag])
                if code == 0 and out.strip():
                    version = out.strip().splitlines()[0]
                    break
            advisory = self._match_advisory(tool, version)
            if advisory:
                findings.append(
                    Finding(
                        check=self.name,
                        severity="high",
                        title=f"Known-vulnerable {tool} version installed",
                        description=(
                            "The installed version of this privilege-bridging tool is "
                            "affected by publicly documented escalation vulnerabilities."
                        ),
                        evidence=f"{resolved}: {version or 'unknown'} -> {advisory}",
                    )
                )
            else:
                findings.append(
                    Finding(
                        check=self.name,
                        severity="info",
                        title=f"{tool} installed",
                        description="A privilege-bridging tool is present; keep it patched and audited.",
                        evidence=f"{resolved}: {version or 'version unknown'}",
                    )
                )
        return findings

    def _match_advisory(self, tool, version):
        if not version or tool not in self.ADVISORIES:
            return None
        normalized = version.lower()
        for prefix in (f"{tool} version", tool, "version"):
            if normalized.startswith(prefix):
                normalized = normalized[len(prefix):].strip()
                break
        for (lo, hi), cves in self.ADVISORIES[tool]:
            if self._version_in_range(normalized, lo, hi):
                return "; ".join(cves)
        return None

    def _version_in_range(self, version, lo, hi):
        def key(v):
            nums = []
            for part in v.split("."):
                digit = ""
                for ch in part:
                    if ch.isdigit():
                        digit += ch
                    else:
                        break
                nums.append(int(digit) if digit else 0)
            while len(nums) < 4:
                nums.append(0)
            return tuple(nums)

        def with_patch(v, k):
            if "p" in v:
                p = v.split("p")[-1]
                return k[:3] + (int(p) if p.isdigit() else 0,)
            return k

        k = with_patch(version, key(version))
        klo = with_patch(lo, key(lo))
        khi = with_patch(hi, key(hi))
        return klo <= k <= khi


def run_checks(root=None, platform=None):
    checks = [
        WritablePathCheck(),
        UnquotedServicePathsCheck(),
        CredentialFilesCheck(),
        WeakPermissionsCheck(),
        SudoToolsCheck(),
    ]
    findings = []
    for check in checks:
        findings.extend(check.findings(root=root, platform=platform))
    return findings


def check_names():
    return [
        WritablePathCheck.name,
        UnquotedServicePathsCheck.name,
        CredentialFilesCheck.name,
        WeakPermissionsCheck.name,
        SudoToolsCheck.name,
    ]
