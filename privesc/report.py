import json
import platform
import socket
import time
from collections import Counter

from .checks import SEVERITIES


class Report:
    def __init__(self, findings, demos=None, host=None, generated_at=None):
        self.findings = list(findings)
        self.demos = list(demos) if demos else []
        self.host = host or {
            "hostname": socket.gethostname(),
            "platform": platform.platform(),
            "python": platform.python_version(),
        }
        self.generated_at = generated_at or time.strftime("%Y-%m-%dT%H:%M:%S")

    def summary(self):
        counts = Counter(f.severity for f in self.findings)
        return {sev: counts[sev] for sev in SEVERITIES}

    def to_dict(self):
        return {
            "host": self.host,
            "generated_at": self.generated_at,
            "summary": self.summary(),
            "findings": [
                {
                    "check": f.check,
                    "severity": f.severity,
                    "title": f.title,
                    "description": f.description,
                    "evidence": f.evidence,
                    "remediation_key": f.remediation_key,
                }
                for f in self.findings
            ],
            "demos": [
                {
                    "name": d.name,
                    "summary": d.summary,
                    "success": d.success,
                    "steps": list(d.steps),
                    "artifacts": {k: str(v) for k, v in d.artifacts.items()},
                }
                for d in self.demos
            ],
        }

    def to_json(self, indent=2):
        return json.dumps(self.to_dict(), indent=indent)

    def to_markdown(self):
        lines = ["# Privilege Escalation Audit Report", ""]
        lines.append(f"- Host: {self.host['hostname']} ({self.host['platform']})")
        lines.append(f"- Generated: {self.generated_at}")
        lines.append("")
        summary = self.summary()
        lines.append("## Summary")
        lines.append("")
        lines.append("| Severity | Count |")
        lines.append("|----------|-------|")
        for sev in SEVERITIES:
            lines.append(f"| {sev} | {summary[sev]} |")
        lines.append("")

        if self.findings:
            lines.append("## Findings")
            lines.append("")
            for f in self.findings:
                lines.append(f"### [{f.severity}] {f.title}")
                lines.append("")
                lines.append(f"- **Check**: `{f.check}`")
                lines.append(f"- **Description**: {f.description}")
                if f.evidence:
                    lines.append(f"- **Evidence**: `{f.evidence}`")
                lines.append("")

        if self.demos:
            lines.append("## Sandboxed Demos")
            lines.append("")
            for d in self.demos:
                status = "success" if d.success else "failed"
                lines.append(f"### {d.name} ({status})")
                lines.append("")
                lines.append(d.summary)
                lines.append("")
                for step in d.steps:
                    lines.append(f"- {step}")
                lines.append("")

        lines.append("## Notes")
        lines.append("")
        lines.append(
            "This report was produced by read-only checks and sandboxed demos; "
            "no system configuration was modified."
        )
        lines.append("")
        return "\n".join(lines)

    def to_text(self):
        lines = [
            "Privilege Escalation Audit Report",
            "================================",
            f"Host: {self.host['hostname']} ({self.host['platform']})",
            f"Generated: {self.generated_at}",
            "",
            "Summary:",
        ]
        for sev in SEVERITIES:
            count = self.summary()[sev]
            if count:
                lines.append(f"  {sev}: {count}")
        if not any(self.summary().values()):
            lines.append("  (no findings)")
        lines.append("")
        for f in self.findings:
            lines.append(f"[{f.severity.upper()}] {f.title}")
            lines.append(f"    {f.description}")
            if f.evidence:
                lines.append(f"    evidence: {f.evidence}")
        for d in self.demos:
            lines.append("")
            lines.append(f"[DEMO] {d.name}: {'success' if d.success else 'failed'}")
            lines.append(f"    {d.summary}")
        return "\n".join(lines) + "\n"
