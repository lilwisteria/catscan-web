"""Command line interface: ``python -m catscan scan http://127.0.0.1:3000``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from catscan import __version__
from catscan.analysis import ai_assist
from catscan.core.engine import ScanReport, run_scan
from catscan.core.models import Status
from catscan.core.scope import ScopeError
from catscan.core.session import build_client, build_policy
from catscan.reporting.diff import ReportFormatError, diff_reports, load_report
from catscan.reporting.html_report import write_html
from catscan.reporting.integrity import IntegrityError, seal, verify
from catscan.reporting.json_report import write_json

BANNER = r"""
 /\_/\   CatScan {version}
( o.o )  Web security configuration scanner
 > ^ <   Local lab targets only (+ explicitly allowed hosts)
"""

STATUS_STYLE = {
    Status.PASS: "green",
    Status.FAIL: "red",
    Status.INCONCLUSIVE: "yellow",
    Status.NOT_APPLICABLE: "cyan",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="catscan", description="Scope-limited web security scanner")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan a local lab target")
    scan.add_argument("target", help="e.g. http://127.0.0.1:3000")
    scan.add_argument("--json", metavar="FILE", help="write the JSON report to FILE")
    scan.add_argument("--html", metavar="FILE", help="write the HTML report to FILE")
    scan.add_argument("--max-requests", type=int, help="request budget (default 50; 40 for an allowed remote host)")
    scan.add_argument("--timeout", type=float, default=5.0, help="seconds per request (default 5)")
    scan.add_argument("--delay", type=float, help="seconds between requests (remote hosts: at least 0.5)")
    scan.add_argument(
        "--allow-port", type=int, action="append",
        help="extra allowed port (default: only 3000); can be repeated",
    )
    scan.add_argument(
        "--allow-host", action="append", metavar="HOST",
        help="authorise ONE exact remote hostname (https, port 443, passive profile); "
             "use only for a system you have written permission to test",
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
    ui = sub.add_parser("ui", help="start the local web interface (loopback only)")
    ui.add_argument("--port", type=int, default=8765, help="port for the interface (default 8765)")
    ui.add_argument("--allow-port", type=int, action="append", help="extra allowed target port (default: 3000)")
    ui.add_argument("--allow-host", action="append", metavar="HOST",
                    help="authorise ONE exact remote hostname (same rules as 'scan')")
    an = sub.add_parser("analyze", help="AI-assisted explanation of a JSON report (off by default)")
    an.add_argument("report", help="JSON report written by 'scan --json'")
    an.add_argument("--lang", choices=("en", "tr"), default="en", help="language of the explanation")
    an.add_argument("--out", metavar="FILE", help="output file (default: next to the report)")
    an.add_argument("--send", action="store_true",
                    help="really send the findings to the AI service (needs ANTHROPIC_API_KEY); "
                         "without it only a prompt file is written and nothing leaves this computer")
    an.add_argument("--model", default=ai_assist.DEFAULT_MODEL, help=f"model name (default {ai_assist.DEFAULT_MODEL})")
    return parser


def run_ui(args: argparse.Namespace, console: Console) -> int:
    from catscan.webui import make_server

    try:
        policy = build_policy(args.allow_port, args.allow_host or ())
        server = make_server(policy, args.port)
    except (ValueError, OSError) as exc:
        console.print(f"[red]Cannot start the web interface:[/red] {escape(str(exc))}")
        return 3
    console.print(f"CatScan web interface (loopback only). Open this address in your browser:\n  {server.start_url}",
                  highlight=False, markup=False)
    console.print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        console.print("Stopped.")
    finally:
        server.server_close()
    return 0


def run_analyze(args: argparse.Namespace, console: Console) -> int:
    path = Path(args.report)
    try:
        raw = path.read_bytes()
        prepared = ai_assist.prepare(json.loads(raw), raw)
    except (OSError, ValueError, ai_assist.AnalysisError) as exc:
        console.print(f"[red]Cannot read the report:[/red] {escape(str(exc))}")
        return 3
    prompt = ai_assist.build_prompt(prepared, args.lang)
    if not args.send:
        out = Path(args.out) if args.out else path.with_suffix(".ai-prompt.md")
        ai_assist.write(out, ai_assist.render_prompt_file(prompt, prepared))
        console.print(f"Prompt written to {out}. [green]Nothing was sent anywhere.[/green]")
        console.print("Paste it into an AI assistant, or re-run with --send to let CatScan ask the service.")
        return 0
    key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not key:
        console.print("[red]No API key.[/red] Set the ANTHROPIC_API_KEY environment variable (never put it in a file).")
        return 3
    console.print(
        f"Sending {len(prepared.findings)} findings (id, title, status, severity, confidence, evidence, "
        f"remediation) to {ai_assist.API_HOST}.", highlight=False)
    try:
        text = ai_assist.request_analysis(prompt, key, args.model)
    except ai_assist.AnalysisError as exc:
        console.print(f"[red]AI analysis failed:[/red] {escape(str(exc))}")
        return 3
    out = Path(args.out) if args.out else path.with_suffix(".ai-analysis.md")
    ai_assist.write(out, ai_assist.render_markdown(text, prepared, args.model))
    console.print(f"AI-generated analysis written to {out} (advisory; CatScan results are unchanged).")
    return 0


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
        ("Not comparable (not a fix)", result.not_comparable, "yellow"),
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
        f"not applicable: {s['not_applicable']}  "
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
    if args.command == "ui":
        return run_ui(args, console)
    if args.command == "analyze":
        return run_analyze(args, console)
    console.print(BANNER.format(version=__version__), markup=False, highlight=False)

    try:
        policy = build_policy(args.allow_port, args.allow_host or ())
    except ValueError as exc:
        console.print(f"[red]Invalid --allow-host:[/red] {escape(str(exc))}")
        return 2
    if policy.is_remote(args.target):
        console.print(
            "[yellow]Authorised remote host: passive profile "
            "(rate-limited, small request budget, data routes skipped).[/yellow]"
        )
    try:
        with build_client(
            args.target, policy, max_requests=args.max_requests, delay=args.delay, timeout=args.timeout
        ) as client:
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
