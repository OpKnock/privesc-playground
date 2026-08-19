import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class DemoResult:
    name: str
    summary: str
    steps: list = field(default_factory=list)
    success: bool = False
    artifacts: dict = field(default_factory=dict)

    def describe(self):
        lines = [f"[{self.name}] {'SUCCESS' if self.success else 'FAILED'}", self.summary]
        lines.extend(f"  - {step}" for step in self.steps)
        for key, value in self.artifacts.items():
            lines.append(f"  artifact {key}: {value}")
        return "\n".join(lines)


def _sandbox(root):
    return Path(tempfile.mkdtemp(prefix="privesc-demo-")) if root is None else Path(root)


def _env(**overrides):
    env = dict(os.environ)
    env.update(overrides)
    return env


def demo_writable_path(root=None):
    sandbox = _sandbox(root)
    attacker_bin = sandbox / "attacker_bin"
    attacker_bin.mkdir()
    victim = sandbox / "victim.py"
    marker = "ATTACKER_HIJACK_EXECUTED"

    if os.name == "nt":
        tool = attacker_bin / "backup.bat"
        tool.write_text(f"@echo {marker}\r\n", encoding="utf-8")
    else:
        tool = attacker_bin / "backup"
        tool.write_text(f"#!/bin/sh\necho {marker}\n", encoding="utf-8")
        tool.chmod(0o755)
    victim.write_text(
        "import subprocess\n"
        "subprocess.run('backup', shell=True, check=True)\n",
        encoding="utf-8",
    )

    proc = subprocess.run(
        [sys.executable, str(victim)],
        capture_output=True,
        text=True,
        cwd=str(sandbox),
        env=_env(PATH=str(attacker_bin) + os.pathsep + os.environ.get("PATH", "")),
        timeout=30,
    )
    success = marker in proc.stdout
    return DemoResult(
        name="writable_path",
        summary=(
            "PATH hijacking: a privileged script calls the bare command name 'backup'. "
            "The attacker controls a directory earlier in PATH and plants a 'backup' "
            "binary, so the privileged process executes attacker code."
        ),
        steps=[
            f"Created attacker-controlled directory {attacker_bin}",
            "Planted fake 'backup' tool inside it",
            f"Ran the victim script with {attacker_bin} prepended to PATH",
            f"Victim output: {proc.stdout.strip()!r}",
        ],
        success=success,
        artifacts={"attacker_bin": str(attacker_bin), "victim": str(victim), "output": proc.stdout.strip()},
    )


def demo_unquoted_service(root=None):
    sandbox = _sandbox(root)
    program_files = sandbox / "Program Files"
    service_dir = program_files / "Insecure Service"
    service_dir.mkdir(parents=True)
    service_dir.joinpath("app.exe").write_bytes(b"intended service binary")
    hijack = program_files.joinpath("Insecure.exe")
    hijack.write_bytes(b"attacker planted binary")
    image_path = str(service_dir / "app.exe")

    from privesc.checks import is_unquoted, unquoted_candidates

    candidates = [c for c in unquoted_candidates(image_path) if c != image_path]
    existing = [c for c in candidates if Path(c).exists()]
    hijacked = any(Path(c) == hijack for c in candidates)
    return DemoResult(
        name="unquoted_service_path",
        summary=(
            "Unquoted service path: the ImagePath contains spaces but no quotes. "
            "Windows probes each space-separated prefix as an executable, so a file "
            "the attacker created at an earlier prefix wins."
        ),
        steps=[
            f"Service ImagePath (unquoted, quotes=False): {image_path}",
            f"Windows resolution order: {', '.join(candidates)}",
            f"Attacker planted {hijack}",
            f"Candidate chosen by Windows: {existing}",
        ],
        success=hijacked,
        artifacts={"image_path": image_path, "candidates": candidates, "existing": [str(e) for e in existing]},
    )


def demo_credential_file(root=None):
    sandbox = _sandbox(root)
    ssh_dir = sandbox / "home" / ".ssh"
    ssh_dir.mkdir(parents=True)
    key = ssh_dir / "id_rsa"
    secret = "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE-SECRET-KEY-MATERIAL-FOR-DEMO\n-----END OPENSSH PRIVATE KEY-----\n"
    key.write_text(secret, encoding="utf-8")
    if os.name != "nt":
        key.chmod(0o644)

    reader = sandbox / "attacker_read.py"
    reader.write_text(
        "import sys\n"
        "data = open(sys.argv[1]).read()\n"
        "print('STOLEN', 'PRIVATE KEY' in data)\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, str(reader), str(key)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    success = proc.returncode == 0 and "STOLEN True" in proc.stdout
    return DemoResult(
        name="credential_file",
        summary=(
            "Accessible credential file: an SSH private key is world-readable. "
            "Any local user can copy it and reuse the key for lateral movement."
        ),
        steps=[
            f"Created credential file {key} (mode {oct(os.stat(key).st_mode & 0o7777)})",
            "An unprivileged process read it without any bypass",
            f"Reader output: {proc.stdout.strip()!r}",
        ],
        success=success,
        artifacts={"key": str(key), "world_readable": bool(os.stat(key).st_mode & 0o004)},
    )


def demo_weak_permissions(root=None):
    sandbox = _sandbox(root)
    cron_dir = sandbox / "cron.d"
    cron_dir.mkdir()
    script = cron_dir / "backup.sh"
    script.write_text("#!/bin/sh\necho original-root-backup\n", encoding="utf-8")
    if os.name != "nt":
        script.chmod(0o666)
        cron_dir.chmod(0o777)

    payload = "#!/bin/sh\nrm -rf /home/victim; echo attacker-code\n"
    script.write_text(payload, encoding="utf-8")
    content = script.read_text(encoding="utf-8")
    success = content == payload
    return DemoResult(
        name="weak_permissions",
        summary=(
            "World-writable cron script: a root-scheduled script is writable by any "
            "local user. The attacker overwrites it, and the next cron run executes "
            "attacker code as root."
        ),
        steps=[
            f"Created world-writable script {script}",
            "Attacker overwrote the script content",
            f"Next cron execution would run: {content.strip().splitlines()[-1]!r}",
        ],
        success=success,
        artifacts={"script": str(script), "attacker_content": content},
    )


def demo_sudo_tool(root=None):
    sandbox = _sandbox(root)
    shim = sandbox / "sudo"
    shim.write_text(
        "import os, subprocess, sys\n"
        "editor = os.environ.get('SUDO_EDITOR', '')\n"
        "if editor:\n"
        "    subprocess.run(editor, shell=True)\n"
        "print('sudo shim: elevated command simulated, args=', sys.argv[1:])\n",
        encoding="utf-8",
    )
    marker = "SUDO_EDITOR_PAYLOAD_EXECUTED"
    proc = subprocess.run(
        [sys.executable, str(shim), "--editor", "/etc/sudoers"],
        capture_output=True,
        text=True,
        cwd=str(sandbox),
        env=_env(
            SUDO_EDITOR=f'{sys.executable} -c "print(\'{marker}\')"',
        ),
        timeout=30,
    )
    success = marker in proc.stdout
    return DemoResult(
        name="sudo_tool",
        summary=(
            "Unsanitized environment variable in a sudo-like tool: the simulation of "
            "sudoedit-style behavior executes the attacker-supplied SUDO_EDITOR "
            "variable, demonstrating how a misconfigured privilege-bridging tool "
            "turns an environment variable into code execution."
        ),
        steps=[
            f"Created sandboxed sudo shim {shim}",
            "Attacker set SUDO_EDITOR to a command of their choice",
            "The shim executed it as if under elevated privileges",
            f"Output: {proc.stdout.strip()!r}",
        ],
        success=success,
        artifacts={"shim": str(shim), "output": proc.stdout.strip()},
    )


DEMOS = {
    "writable_path": demo_writable_path,
    "unquoted_service_path": demo_unquoted_service,
    "credential_file": demo_credential_file,
    "weak_permissions": demo_weak_permissions,
    "sudo_tool": demo_sudo_tool,
}


def demo_names():
    return sorted(DEMOS)


def run_demo(name, root=None):
    if name not in DEMOS:
        raise KeyError(f"unknown demo {name!r}; available: {', '.join(demo_names())}")
    return DEMOS[name](root=root)


def run_demos(root=None):
    return [run_demo(name, root=root) for name in demo_names()]
