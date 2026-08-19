import argparse
import sys

from .checks import run_checks
from .demo import demo_names, run_demo, run_demos
from .hardening import all_remediations, remediation_for
from .report import Report


def build_parser():
    parser = argparse.ArgumentParser(
        prog="privesc-playground",
        description="Local privilege-escalation learning playground (defensive/educational).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="run read-only security checks")
    scan.add_argument("--root", default=None, help="scan root (default: real system)")

    demos = sub.add_parser("demos", help="run sandboxed exploit demos")
    demos.add_argument("--name", choices=demo_names(), default=None, help="run a single demo")

    harden = sub.add_parser("harden", help="show hardening guidance")
    harden.add_argument("--name", default=None, help="remediation for one check")
    return parser


def cmd_scan(args):
    findings = run_checks(root=args.root)
    report = Report(findings)
    print(report.to_markdown())


def cmd_demos(args):
    if args.name:
        results = [run_demo(args.name)]
    else:
        results = run_demos()
    for result in results:
        print(result.describe())
        print()


def cmd_harden(args):
    if args.name:
        items = [remediation_for(args.name)]
    else:
        items = all_remediations()
    for remediation in items:
        if remediation is None:
            print(f"no remediation known for {args.name}")
            continue
        print(f"[{remediation.name}] {remediation.summary}")
        for step in remediation.steps:
            print(f"  - {step}")
        print()


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        cmd_scan(args)
    elif args.command == "demos":
        cmd_demos(args)
    elif args.command == "harden":
        cmd_harden(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
