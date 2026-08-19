from dataclasses import dataclass, field


@dataclass(frozen=True)
class Remediation:
    name: str
    summary: str
    steps: list = field(default_factory=list)
    references: list = field(default_factory=list)


REMEDIATIONS = {
    "writable_path": Remediation(
        name="writable_path",
        summary="Keep every PATH directory private to root and free of empty entries.",
        steps=[
            "Remove empty (current-directory) entries from PATH for privileged accounts.",
            "Ensure all PATH directories are owned by root and mode 0755 or stricter.",
            "Use absolute paths in scripts, services, cron jobs, and init files.",
            "Audit writable directories with: find / -xdev -type d -perm -0002 -print",
            "Prefer /usr/local/bin and system paths over user-writable directories in PATH.",
        ],
        references=[
            "OWASP Command Injection Defense Cheat Sheet (PATH hijacking)",
            "GTFOBins: exploitation of environment-controlled binaries",
        ],
    ),
    "unquoted_service_paths": Remediation(
        name="unquoted_service_paths",
        summary="Always quote service ImagePath values so Windows does not guess executables.",
        steps=[
            "Wrap every ImagePath containing spaces in double quotes: \"C:\\Program Files\\App\\svc.exe\".",
            "Scan for vulnerable services with: wmic service get name,pathname | findstr /i /v \"\\\"\"",
            "Alternatively scan via PowerShell: Get-CimInstance Win32_Service | Where-Object {$_.PathName -notmatch '\"'}.",
            "Run services from paths without spaces when possible.",
            "Ensure service executable directories are ACL-restricted to administrators only.",
        ],
        references=[
            "Microsoft: Service ImagePath configuration guidance",
            "HijackLibs / MITRE ATT&CK T1574.009 (Path Interception by Unquoted Path)",
        ],
    ),
    "credential_files": Remediation(
        name="credential_files",
        summary="Credentials must be readable only by their owner.",
        steps=[
            "chmod 600 on SSH keys, .netrc, .pgpass, and other secret files.",
            "Use a dedicated secret store or OS keyring instead of plaintext files.",
            "Ensure parent directories are private: chmod 700 ~/.ssh and ~/.aws.",
            "Rotate any credential that was ever world-readable.",
            "On Windows, review ACLs so secrets are not inherited to Users/Everyone.",
        ],
        references=[
            "SSH server documentation: key file permissions",
            "MITRE ATT&CK T1552.001 (Unsecured Credentials: Files)",
        ],
    ),
    "weak_permissions": Remediation(
        name="weak_permissions",
        summary="Privileged code must not depend on world-writable files or directories.",
        steps=[
            "Remove world/group write bits from files executed or read by root.",
            "Keep cron scripts in root-owned, 0755 directories.",
            "Strip setuid/setgid bits unless strictly required and audited.",
            "Scan periodically: find / -xdev -perm -0002 -type f -print",
            "Mount user-writable filesystems with nodev,nosuid,noexec where possible.",
        ],
        references=[
            "MITRE ATT&CK T1548.001 (Setuid and Setgid)",
            "MITRE ATT&CK T1574.010 (Path Interception: Services File Permissions)",
        ],
    ),
    "sudo_tools": Remediation(
        name="sudo_tools",
        summary="Keep privilege-bridging tools patched and configured with least privilege.",
        steps=[
            "Track CVE announcements and patch sudo, pkexec, and doas promptly.",
            "Restrict sudoers entries to the exact command plus arguments needed.",
            "Use env_reset and an explicit safe env allowlist in /etc/sudoers.",
            "Remove NOPASSWD entries unless the risk is accepted and documented.",
            "Audit installed versions: sudo --version, pkexec --version, doas -V.",
        ],
        references=[
            "Sudo changelog and security advisories",
            "CVE-2021-3156 (Baron Samedit), CVE-2021-4034 (PwnKit), CVE-2023-22809",
        ],
    ),
}


def remediation_for(name):
    return REMEDIATIONS.get(name)


def all_remediations():
    return [REMEDIATIONS[name] for name in sorted(REMEDIATIONS)]
