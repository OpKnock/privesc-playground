# Privesc Playground

A local privilege-escalation **learning** playground written in pure Python
(standard library only). It teaches the most common real-world privilege
escalation vectors — PATH hijacking, unquoted service paths, accessible
credential files, weak permissions, and vulnerable sudo-like tools — in a
safe, sandboxed way:

- **(a) Read-only checks** scan the current machine (or a provided root) for
  the five classic misconfigurations. They never modify anything.
- **(b) Exploit demos** simulate each misconfiguration *concept* inside a
  temporary sandbox directory with no real system changes.
- **(c) Hardening module** explains remediation steps for every vector.
- **(d) Report generator** produces Markdown, JSON, and plain-text reports.

> **Intended use only for education and defense.** Use the scanner on machines
> you own or administer, and run the demos anywhere — they are fully
> sandboxed. Do not use this knowledge against systems you do not own or are
> not explicitly authorized to test.

## Features

- **Five read-only checks** (pure logic, injectable dependencies for testing):
  - `writable_path` — world-writable / user-owned dirs in PATH, empty (CWD)
    PATH entries (Unix); CWD-entry detection on Windows.
  - `unquoted_service_paths` — parses Windows service ImagePaths and
    enumerates the exact executables Windows would try (Windows branch).
  - `credential_files` — SSH keys, `.netrc`, `.pgpass`, AWS creds, kube
    config, … checked for world/group readability.
  - `weak_permissions` — world-writable files/dirs, setuid/setgid objects,
    permissive home dirs (Unix branch).
  - `sudo_tools` — detects installed sudo/doas/su/pkexec/runas, parses
    versions, and cross-references a small static advisory table
    (CVE-2021-3156, CVE-2021-4034, CVE-2023-22809).
- **Sandboxed exploit demos** for all five vectors. Each demo builds its own
  vulnerable fixture under a temp directory, demonstrates the attack concept,
  and reports success + artifacts. Nothing outside the sandbox is touched.
- **Hardening guidance** with concrete, actionable steps per check.
- **Reports** in Markdown / JSON / text with severity summaries.
- **Cross-platform aware** with explicit Windows and Unix branches.
- **Zero runtime dependencies** — pure Python 3.9+ standard library.

## Install

```sh
pip install -e .        # optional; tests work from the source tree directly
```

## Usage

```sh
# Run all checks against the real machine (read-only)
python -m privesc scan

# Scan a fixture directory instead (deterministic, safe)
python -m privesc scan --root ./tests-fixtures

# Run all sandboxed demos
python -m privesc demos

# Run one demo
python -m privesc demos --name credential_file

# Show hardening guidance
python -m privesc harden
python -m privesc harden --name unquoted_service_paths
```

As a library:

```python
from privesc import run_checks, run_demos, Report

findings = run_checks()            # read-only audit of the current machine
results = run_demos()              # sandboxed concept demos
print(Report(findings, results).to_markdown())
```

## Project layout

```
privesc/checks.py      five read-only checks + Finding model
privesc/demo.py        sandboxed exploit-concept demos
privesc/hardening.py   remediation guidance per check
privesc/report.py      Markdown / JSON / text report generation
privesc/cli.py         command line interface
tests/                 pytest suite (offline, uses crafted fixtures)
```

## Testing

```sh
python -m pytest -q
```

The suite runs fully offline. Checks are tested against crafted temp-dir
fixtures with injected `mode_fn`/`path_env`/`service_reader`/`runner`
dependencies so behavior is deterministic on any host OS; demos are verified
to succeed, stay inside their sandbox, and produce artifacts; report
generation is validated for content and structure.

## Notes on platform branches

- POSIX mode-bit analysis (world-writable, setuid, 0o600 keys) is meaningful
  only on Unix; on Windows those checks report an explanatory `info` finding
  (Windows ACLs require a native scanner, e.g. `icacls`).
- The unquoted-service-path check reads the real registry on Windows and is
  inert elsewhere; its parsing logic is unit-tested everywhere.
- The sudo-tool check uses a small static advisory table — an educational
  subset, not a replacement for a real vulnerability scanner.

## Legal and ethical notes

- This is a defensive/educational tool: it teaches how misconfigurations are
  found and exploited so they can be **fixed**.
- The demos run entirely inside temporary directories; they do not elevate
  privileges, change system state, or touch files outside the sandbox.
- Only run the scanner against machines you own or are authorized to audit.
