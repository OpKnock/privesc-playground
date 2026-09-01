# Privesc Playground

A local privilege-escalation **learning** playground written in pure Python (standard library only). It teaches the most common real-world privilege escalation vectors — PATH hijacking, unquoted service paths, accessible credential files, weak permissions, and vulnerable sudo-like tools — in a safe, sandboxed way:

- **(a) Read-only checks** scan the current machine (or a provided root) for the five classic misconfigurations. They never modify anything.
- **(b) Exploit demos** simulate each misconfiguration *concept* inside a temporary sandbox directory with no real system changes.
- **(c) Hardening module** explains remediation steps for every vector.
- **(d) Report generator** produces Markdown, JSON, and plain-text reports.

> **Intended use only for education and defense.** Use the scanner on machines you own or administer, and run the demos anywhere — they are fully sandboxed. Do not use this knowledge against systems you do not own or are not explicitly authorized to test.

## Overview

The Privesc Playground is an educational security tool designed to demonstrate privilege escalation vectors and techniques in a controlled, educational environment. This tool helps security professionals and developers understand common privilege escalation misconfigurations and how to remediate them without risking production systems.

**Important:** This tool is intended solely for educational and authorized security testing purposes. Only run privilege escalation scans on systems you own or have explicit written permission to test. Unauthorized privilege escalation testing may violate applicable laws and regulations (CFAA, state computer crime laws, and others).

## Features

### Five Read-Only Checks

The scanner performs pure logic audits without modifying anything:

| Check | Description | Platform |
|-------|-------------|----------|
| **writable_path** | World-writable/user-owned directories in PATH; empty CWD PATH entries (Unix) / CWD-entry detection (Windows) | Unix/Windows |
| **unquoted_service_paths** | Parses Windows service ImagePaths and enumerates executables Windows would try | Windows |
| **credential_files** | SSH keys, .netrc, .pgpass, AWS creds, kube config - checked for world/group readability | Cross-platform |
| **weak_permissions** | World-writable files/dirs, setuid/setgid objects, permissive home dirs (Unix) | Unix |
| **sudo_tools** | Detects installed sudo/doas/su/pkexec/runas, parses versions, references CVE advisory table | Cross-platform |

Each check is designed with injectable dependencies for deterministic testing.

### Sandboxed Exploit Demos

- **Isolated environment**: Each demo builds its own vulnerable fixture under a temporary directory
- **Concept demonstration**: Shows attack concepts without real system changes
- **Artifact reporting**: Reports success/failure and produces artifacts within the sandbox
- **No external impact**: Nothing outside the sandbox is touched

### Hardening Guidance

Concrete, actionable remediation steps for every check:

- **writable_path**: Remove world-writable permissions, restrict directory ownership
- **unquoted_service_paths**: Use quoted service paths, implement path validation
- **credential_files**: Restrict file permissions, use secret management tools
- **weak_permissions**: Apply least-privilege principles, remove setuid/setgid where unnecessary
- **sudo_tools**: Implement proper sudo configuration, use specific user/command restrictions

### Reports

- **Markdown**: Human-readable reports with finding details and severity summaries
- **JSON**: Machine-readable reports with structured data
- **Plain-text**: Summary reports for quick review

### Cross-Platform Support

- **Explicit Windows and Unix branches**: Checks adapt based on platform
- **Consistent behavior**: Deterministic results via injected dependencies
- **Cross-platform reporting**: Unified report formats across operating systems

### Zero Runtime Dependencies

- **Pure Python 3.9+ standard library**: No external packages required
- **Offline test suite**: All tests run fully offline
- **Deterministic behavior**: Injected dependencies ensure consistent testing

## Installation

### Requirements

- Python 3.9+
- `pip install -e .` for development mode (optional; tests work from source tree)

### Setup

```bash
# Create and activate virtual environment
python -m venv .venv
.venv\Scripts\activate          # Windows
# source .venv/bin/activate     # macOS/Linux

# Install the package
pip install -e .
```

### Verify Installation

```bash
python -m pytest --version
python -m privesc --help
```

## Usage Examples

### Run All Checks (Read-Only)

```bash
python -m privesc scan
```

### Scan a Fixture Directory

```bash
python -m privesc scan --root ./tests-fixtures
```

### Run All Sandboxed Demos

```bash
python -m privesc demos
```

### Run One Demo

```bash
python -m privesc demos --name credential_file
```

### Show Hardening Guidance

```bash
python -m privesc harden
python -m privesc harden --name unquoted_service_paths
```

### As a Library

```python
from privesc import run_checks, run_demos, Report

# Read-only audit of current machine
findings = run_checks()

# Sandboxed concept demos
results = run_demos()

# Generate markdown report
print(Report(findings, results).to_markdown())
```

## Project Layout

```
privesc/checks.py      five read-only checks + Finding model
privesc/demo.py        sandboxed exploit-concept demos
privesc/hardening.py   remediation guidance per check
privesc/report.py      Markdown / JSON / text report generation
privesc/cli.py         command line interface
tests/                 pytest suite (offline, uses crafted fixtures)
```

## Testing

```bash
python -m pytest -q
```

The suite runs fully offline. Checks are tested against crafted temp-dir fixtures with injected `mode_fn`/`path_env`/`service_reader`/`runner` dependencies so behavior is deterministic on any host OS; demos are verified to succeed, stay inside their sandbox, and produce artifacts; report generation is validated for content and structure.

## Legal and Ethical Notes

### Defensive/Educational Tool

This tool is designed for defensive education and audit practice. Key principles:

- **This teaches how misconfigurations are found and exploited so they can be fixed**
- **Demos run entirely inside temporary directories**: They do not elevate privileges, change system state, or touch files outside the sandbox
- **Only run the scanner against machines you own or are authorized to audit**
- **Do not use this knowledge against systems you do not own or are not explicitly authorized to test**

### Ethical Use

- Never scan machines you do not own or have explicit permission to audit
- Report any discovered misconfigurations to the appropriate system owners
- Follow responsible disclosure practices for privilege escalation vulnerabilities
- Understand that this tool is for education, not for unauthorized testing

### Legal Compliance

- Unauthorized privilege escalation testing may violate Computer Fraud and Abuse Act (CFAA)
- State computer crime laws may apply depending on jurisdiction
- Always obtain explicit written permission before testing any system

## License

MIT - This project is free to use, modify, and distribute for authorized educational and testing purposes. See the LICENSE file for full terms and conditions.