from __future__ import annotations
import argparse, os, subprocess, sys
from pathlib import Path
from ._version import __version__
from .client import HttpClient
from .config import load_config, identities_from, endpoints_from
from .importers import import_endpoints
from .lab import serve
from .models import Endpoint
from .reporters import write_report
from .scanner import Scanner
from .security import enforce_scope, ScopeError

BANNER = r"""
██████╗  █████╗  ██████╗
██╔══██╗██╔══██╗██╔════╝
██████╔╝███████║██║
██╔══██╗██╔══██║██║
██████╔╝██║  ██║╚██████╗
╚═════╝ ╚═╝  ╚═╝ ╚═════╝
███████╗ ██████╗ █████╗ ███╗   ██╗
██╔════╝██╔════╝██╔══██╗████╗  ██║
███████╗██║     ███████║██╔██╗ ██║
╚════██║██║     ██╔══██║██║╚██╗██║
███████║╚██████╗██║  ██║██║ ╚████║
╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝"""

EXAMPLE_CONFIG = """# BACScan config - secrets via env vars only, never paste real tokens here
target: https://example.com
allowed_hosts: [example.com]
identities:
  alice: {role: user, user_id: "1", headers: {Authorization: "env:ALICE_TOKEN"}}
  bob:   {role: user, user_id: "2", headers: {Authorization: "env:BOB_TOKEN"}}
  admin: {role: admin, headers: {Authorization: "env:ADMIN_TOKEN"}}
endpoints:
  - {method: GET, path: "/api/users/{id}", kind: bola, owner_id: "1"}
  - {method: GET, path: "/api/admin/users", kind: bfla}
"""

def _rich():
    try:
        from rich.console import Console
        return Console()
    except Exception:
        return None

def banner(no_color=False):
    c = None if no_color else _rich()
    if c:
        from rich.align import Align
        from rich.text import Text
        c.print(Align.center(Text(BANNER.strip("\n"), style="bold red")))
        c.print("Broken Access Control Scanner - authorized testing only", style="dim", justify="center")
    else:
        print(BANNER); print("Broken Access Control Scanner - authorized testing only")

def phase(title, no_color=False):
    c = None if no_color else _rich()
    if c:
        from rich.rule import Rule
        c.print(Rule(f"[bold magenta]{title}[/bold magenta]", style="green"))
    else:
        print(f"\n──────── {title} ────────")

def show_findings(findings, no_color=False):
    c = None if no_color else _rich()
    if c:
        from rich.table import Table
        t = Table(title="Findings", expand=False)
        for col in ("Severity", "Conf", "Endpoint", "Identity"):
            t.add_column(col, max_width=44)
        for f in findings:
            style = {"critical": "bold red", "high": "red", "medium": "yellow"}.get(f.severity, "white")
            bar = "█" * (f.confidence // 10) + "░" * (10 - f.confidence // 10)
            t.add_row(f"[{style}]{f.severity.upper()}[/{style}]", f"{bar} {f.confidence}%",
                      f"{f.method} {f.endpoint}", f.identity)
        from rich.align import Align
        c.print(Align.center(t))
    else:
        for f in findings:
            print(f"[{f.severity.upper()}] {f.confidence}% {f.method} {f.endpoint} as {f.identity}")
    if not findings:
        print("No findings above threshold.")

def do_update() -> int:
    root = Path(__file__).resolve().parent.parent
    if (root / ".git").exists():
        dirty = subprocess.run(["git", "-C", str(root), "status", "--porcelain"],
                               capture_output=True, text=True)
        if dirty.stdout.strip():
            print("Local changes present; update skipped. Commit/stash first."); return 1
        r = subprocess.run(["git", "-C", str(root), "pull", "--ff-only"], text=True)
        return r.returncode
    print("ZIP install: download the latest release from https://github.com/huzaifa818/BACScan/releases")
    return 0

def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv in (["--update"], ["update"]):
        return do_update()
    p = argparse.ArgumentParser(prog="bacscan",
        description="BACScan - Broken Access Control scanner (BOLA/IDOR + BFLA), authorized testing only")
    p.add_argument("--version", action="version", version=f"bacscan {__version__}")
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("scan", help="run a scan")
    s.add_argument("-c", "--config", help="YAML/JSON config")
    s.add_argument("-t", "--target", help="base URL (overrides config)")
    s.add_argument("--openapi", help="OpenAPI JSON/YAML to import endpoints")
    s.add_argument("--har", help="HAR file to import endpoints")
    s.add_argument("--burp", help="Burp XML export to import endpoints")
    s.add_argument("--confirm-scope", action="store_true",
                   help="required: you confirm written authorization for this target")
    s.add_argument("--allow-private", action="store_true", help="allow localhost/private lab targets")
    s.add_argument("--unsafe", action="store_true",
                   help="allow non-read methods (POST/PUT/PATCH/DELETE); default safe mode skips them")
    s.add_argument("--delay", type=float, default=0.2, help="seconds between requests")
    s.add_argument("--max-requests", type=int, default=500)
    s.add_argument("--min-confidence", type=int, default=40)
    s.add_argument("-o", "--output", help="report path (.json/.html/.sarif)")
    s.add_argument("--no-color", action="store_true")
    s.add_argument("--quiet", action="store_true")
    lab = sub.add_parser("lab", help="start local vulnerable+fixed lab server")
    lab.add_argument("--port", type=int, default=8765)
    sub.add_parser("init-config", help="write bacscan.example.yaml")
    args = p.parse_args(argv)

    if args.cmd == "init-config":
        Path("bacscan.example.yaml").write_text(EXAMPLE_CONFIG, encoding="utf-8")
        print("Wrote bacscan.example.yaml"); return 0
    if args.cmd == "lab":
        server = serve(port=args.port)
        print(f"BACScan lab on http://127.0.0.1:{args.port} (Ctrl+C to stop)")
        print("Tokens: alice-token (id 1), bob-token (id 2), admin-token")
        try: server.serve_forever()
        except KeyboardInterrupt: pass
        return 0
    if args.cmd != "scan":
        p.print_help(); return 2
    if not args.confirm_scope:
        print("Refusing to scan: pass --confirm-scope only if you have written authorization.")
        return 2
    cfg = load_config(args.config) if args.config else {}
    target = args.target or cfg.get("target")
    if not target:
        print("No target: set target in config or pass -t"); return 2
    try:
        enforce_scope(target, cfg.get("allowed_hosts") or [], args.allow_private)
    except ScopeError as e:
        print(f"Scope blocked: {e}"); return 2
    endpoints = endpoints_from(cfg)
    for src in (args.openapi, args.har, args.burp):
        if src:
            endpoints.extend(import_endpoints(src))
    if not endpoints:
        print("No endpoints: add endpoints in config or import OpenAPI/HAR/Burp."); return 2
    identities = identities_from(cfg)
    if not args.quiet:
        banner(args.no_color); phase("Phase 1: Target Init", args.no_color)
        print(f"Target: {target} | Endpoints: {len(endpoints)} | Identities: {', '.join(identities)}")
        print(f"Safe mode: {'OFF (unsafe methods allowed)' if args.unsafe else 'ON (read-only methods)'}")
        phase("Phase 2: Dual-Identity Replay", args.no_color)
    client = HttpClient(target, delay=args.delay, max_requests=args.max_requests)
    scanner = Scanner(client, identities, safe_mode=not args.unsafe,
                      min_confidence=args.min_confidence)
    findings = scanner.scan(endpoints)
    if not args.quiet:
        phase("Phase 3: Results", args.no_color)
        show_findings(findings, args.no_color)
        for skipped in scanner.skipped:
            print(f"Skipped: {skipped}")
        print(f"Checked {scanner.checked} endpoints, {client.count} requests, {len(findings)} findings.")
    if args.output:
        write_report(findings, {"target": target, "checked": scanner.checked,
                                "requests": client.count, "skipped": scanner.skipped}, args.output)
        print(f"Report written: {args.output}")
    return 1 if any(f.severity in ("critical", "high") for f in findings) else 0

if __name__ == "__main__":
    raise SystemExit(main())
