"""Command line interface: ``python -m catscan scan http://127.0.0.1:3000``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from catscan import __version__
from catscan.core.engine import ScanReport, run_scan
from catscan.core.http import ScopedClient
from catscan.core.models import Status
from catscan.core.scope import RequestBudget, ScopeError, ScopePolicy
from catscan.reporting.diff import ReportFormatError, diff_reports, load_report
from catscan.reporting.html_report import write_html
from catscan.reporting.integrity import IntegrityError, seal, verify
from catscan.reporting.json_report import write_json

BANNER = r"""
 /\_/\   CatScan {version}
( o.o )  Web security configuration scanner
 > ^ <   Local lab targets only (scope-limited)
"""

STATUS_STYLE = {
    Status.PASS: "green",
    Status.FAIL: "red",
    Status.INCONCLUSIVE: "yellow",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="catscan", description="Scope-limited web security scanner")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan a local lab target")
    scan.add_argument("target", help="e.g. http://127.0.0.1:3000")
    scan.add_argument("--json", metavar="FILE", help="write the JSON report to FILE")
    scan.add_argument("--html", metavar="FILE", help="write the HTML report to FILE")
    scan.add_argument("--max-requests", type=int, default=50, help="request budget (default 50)")
    scan.add_argument("--timeout", type=float, default=5.0, help="seconds per request (default 5)")
    scan.add_argument(
        "--allow-port", type=int, action="append",
        help="extra allowed port (default: only 3000); can be repeated",
    )
    diff = sub.add_parser("diff", help="compare two JSON reports (offline, no network)")
    diff.add_argument("old", help="earlier JSON report")
    diff.add_argument("new", help="later JSON report")
    diff.add_argument("--json", metavar="FILE", help="write the diff as JSON to FILE")
    seal_p = sub.add_parser("seal", help="write a SHA-256 manifest of the evidence folder (offline)")
    seal_p.add_argument("--dir", default="evidence", help="evidence folder (default: evidence)")
    verify_p = sub.add_parser("verify", help="check the evidence folder against its SHA-256 manifest")
    verify_p.add_argument("--dir", default="evidence", help="evidence folder (default: evidence)")
    verify_p.add_argument("--sums", metavar="FILE", help="manifest (default: <dir>/SHA256SUMS.txt)")
    return parser


def run_seal(args: argparse.Namespace, console: Console) -> int:
    try:
        out, count = seal(args.dir)
    except IntegrityError as exc:
        console.print(f"[red]Cannot seal:[/red] {escape(str(exc))}")
        return 3
    console.print(f"Sealed {count} files -> {escape(str(out))}")
    return 0


def run_verify(args: argparse.Namespace, console: Console) -> int:
    try:
        res = verify(args.dir, args.sums)
    except IntegrityError as exc:
        console.print(f"[red]Cannot verify:[/red] {escape(str(exc))}")
        return 3
    console.print(f"[green]OK: {len(res.ok)}[/green]")
    for title, items, style in (
        ("MODIFIED", res.modified, "red"),
        ("MISSING", res.missing, "red"),
        ("NOT IN MANIFEST", res.new, "yellow"),
    ):
        if items:
            console.print(f"[{style}]{title}: {len(items)}[/{style}]")
            for rel in items:
                console.print(f"  {escape(rel)}", highlight=False)
    if res.passed:
        console.print("[green]Evidence matches the manifest.[/green]")
        return 0
    console.print("[red]Evidence does NOT match the manifest.[/red]")
    return 4


def print_diff(result, console: Console) -> None:
    if not result.same_target:
        console.print(
            f"[yellow]Warning: reports are for different targets "
            f"({result.old_target} vs {result.new_target}).[/yellow]"
        )
    sections = (
        ("New failures", result.new, "red"),
        ("Resolved", result.resolved, "green"),
        ("Changed (still failing)", result.changed, "yellow"),
        ("No longer evaluable (not a fix)", result.became_inconclusive, "yellow"),
        ("Unchanged failures", result.unchanged, "white"),
    )
    for title, items, style in sections:
        console.print(f"[{style}]{title}: {len(items)}[/{style}]")
        for e in items:
            extra = ""
            if "was" in e:
                extra = f" (was {e['was']['severity']}, conf {e['was']['confidence']})"
            elif "now" in e:
                extra = f" (now {e['now']})"
            console.print(f"  {e['check_id']:<14} {e['severity']:<8} {e['title']}{extra}", highlight=False)


def print_report(report: ScanReport, console: Console) -> None:
    table = Table(title=f"Findings for {report.target}")
    for col in ("ID", "Status", "Severity", "Conf.", "Title", "Evidence"):
        table.add_column(col)
    for f in report.findings:
        style = STATUS_STYLE[f.status]
        table.add_row(
            f.check_id,
            f"[{style}]{f.status.value}[/{style}]",
            f.severity.value,
            f"{f.confidence:.2f}",
            f.title,
            f.evidence,
        )
    console.print(table)
    s = report.summary()
    console.print(
        f"pass: {s['pass']}  fail: {s['fail']}  inconclusive: {s['inconclusive']}  "
        f"requests used: {report.requests_used}"
    )


def run_diff(args: argparse.Namespace, console: Console) -> int:
    try:
        result = diff_reports(load_report(args.old), load_report(args.new))
    except ReportFormatError as exc:
        console.print(f"[red]Cannot compare:[/red] {exc}")
        return 3
    print_diff(result, console)
    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
        console.print(f"Diff written to {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    console = Console()
    if args.command == "diff":
        return run_diff(args, console)
    if args.command == "seal":
        return run_seal(args, console)
    if args.command == "verify":
        return run_verify(args, console)
    console.print(BANNER.format(version=__version__), markup=False, highlight=False)

    ports = frozenset(args.allow_port) if args.allow_port else frozenset({3000})
    policy = ScopePolicy(allowed_ports=ports)
    try:
        with ScopedClient(policy, RequestBudget(args.max_requests), timeout=args.timeout) as client:
            report = run_scan(args.target, client)
    except ScopeError as exc:
        console.print(f"[red]Refused: target is out of scope.[/red] {exc}")
        return 2

    print_report(report, console)
    if args.json:
        path = write_json(report, args.json)
        console.print(f"JSON report written to {path}")
    if args.html:
        path = write_html(report, args.html)
        console.print(f"HTML report written to {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
