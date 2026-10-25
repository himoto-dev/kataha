"""Command line entry point for the HackerOne operations toolkit."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from . import automation
from . import config as config_mod
from .client import H1AuthError, H1Client, H1Error
from .dedupe import corpus_query, search_hacktivity
from .policy import Policy, PolicyViolation
from .recon import recon as run_recon
from .report import build_draft, render_markdown, save_draft, submit, write_draft_file
from .scope import export_targets, sync_program, sync_programs
from .store import Store


def _emit(payload, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False, default=str))
        return
    if isinstance(payload, list):
        for row in payload:
            print(row if isinstance(row, str) else json.dumps(row, ensure_ascii=False, default=str))
        return
    if isinstance(payload, dict):
        for key, value in payload.items():
            print(f"{key}: {value}")
        return
    print(payload)


def _client(cfg, handle: str | None = None, *, force_dry_run: bool | None = None) -> H1Client:
    rate = cfg.rate_for(handle)
    dry = cfg.safety.dry_run if force_dry_run is None else force_dry_run
    return H1Client(
        cfg.username,
        cfg.token,
        base_url=cfg.base_url,
        rate=rate.requests_per_second,
        burst=rate.burst,
        dry_run=dry,
    )


def cmd_doctor(args) -> int:
    cfg = config_mod.load(args.config)
    checks = {
        "config_file": str(Path(args.config).resolve()) if Path(args.config).exists() else "missing",
        "username_set": bool(cfg.username),
        "token_set": bool(cfg.token),
        "db_path": cfg.db_path,
        "dry_run": cfg.safety.dry_run,
        "rate_per_second": cfg.rate.requests_per_second,
        "daily_cap": cfg.safety.max_submissions_per_day,
        "configured_programs": list(cfg.programs),
    }
    if args.json:
        _emit(checks, True)
        return 0
    for key, value in checks.items():
        print(f"{key:20s} {value}")
    return 0


def cmd_programs(args) -> int:
    cfg = config_mod.load(args.config)
    store = Store(cfg.db_path)
    if args.sync:
        client = _client(cfg, force_dry_run=False)
        handles = sync_programs(client, store)
        _emit({"synced": len(handles), "handles": handles}, args.json)
        return 0
    rows = [dict(r) for r in store.programs()]
    if not rows:
        print("no programs cached; run: h1ops programs --sync")
        return 1
    _emit(rows if args.json else [r["handle"] for r in rows], args.json)
    return 0


def cmd_sync(args) -> int:
    cfg = config_mod.load(args.config)
    store = Store(cfg.db_path)
    client = _client(cfg, force_dry_run=False)
    if args.all:
        handles = sync_programs(client, store)
    else:
        handles = [args.handle]
    reports = [sync_program(client, store, h).as_dict() for h in handles]
    _emit(reports, args.json)
    if args.export:
        for handle in handles:
            export_targets(store, handle, args.export)
        print(f"targets exported under {Path(args.export).resolve()}")
    return 0


def cmd_scopes(args) -> int:
    cfg = config_mod.load(args.config)
    store = Store(cfg.db_path)
    rows = [dict(r) for r in store.scopes(args.handle, bounty_only=args.bounty_only)]
    if args.export:
        written = export_targets(store, args.handle, args.export)
        for kind, path in written.items():
            print(f"{kind:12s} {path}")
    _emit(rows, args.json)
    return 0


def cmd_hacktivity(args) -> int:
    cfg = config_mod.load(args.config)
    client = _client(cfg, args.handle, force_dry_run=False)
    query = args.query or corpus_query(args.handle)
    print(f"query: {query}")
    hits = search_hacktivity(client, args.handle, args.title, pages=args.pages)
    _emit([h.as_dict() for h in hits], args.json)
    return 0


def cmd_draft(args) -> int:
    cfg = config_mod.load(args.config)
    store = Store(cfg.db_path)
    draft = build_draft(
        handle=args.handle,
        title=args.title,
        summary=args.summary,
        asset=args.asset,
        steps=args.steps,
        poc=args.poc,
        impact=args.impact,
        remediation=args.remediation,
        cvss_vector=args.cvss,
        scope_type=args.scope_type,
        auth=args.auth,
        weakness_id=args.weakness,
        structured_scope_id=args.scope_id,
    )
    finding_id = save_draft(store, draft, asset=args.asset, vuln_class=args.vuln_class)
    out = args.out or str(Path("drafts") / f"{args.handle}-{finding_id}.md")
    path = write_draft_file(draft, out)
    print(render_markdown(draft))
    print(f"\n--- saved: {path} (finding {finding_id}) ---")
    for warning in draft.warnings:
        print(f"WARN {warning}")
    return 0


def cmd_submit(args) -> int:
    cfg = config_mod.load(args.config)
    store = Store(cfg.db_path)
    row = store.conn.execute("SELECT * FROM drafts WHERE finding_id = ?", (args.finding,)).fetchone()
    if row is None:
        print(f"no local draft for finding {args.finding}")
        return 1
    policy = Policy(cfg, store)
    client = _client(cfg, row["handle"], force_dry_run=not args.live)

    draft = build_draft(
        handle=row["handle"],
        title=row["title"],
        summary="",
        asset="",
        steps=[],
        poc="",
        impact="",
        remediation="",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    )
    draft.body = row["body"]
    draft.finding_id = int(row["id"])
    draft.warnings = []

    try:
        result = submit(client, store, policy, draft, confirm=args.confirm, two_stage=not args.direct)
    except PolicyViolation as exc:
        print(f"policy: {exc}")
        return 2
    _emit(result.as_dict(), args.json)
    return 0 if result.ok else 1


def cmd_status(args) -> int:
    cfg = config_mod.load(args.config)
    store = Store(cfg.db_path)
    findings = [dict(r) for r in store.findings(args.handle)]
    payload = {
        "db": cfg.db_path,
        "findings": len(findings),
        "draft": sum(1 for f in findings if f["status"] == "draft"),
        "submitted": sum(1 for f in findings if f["status"] == "submitted"),
        "rows": findings if args.verbose else [],
    }
    _emit(payload, args.json)
    return 0


def cmd_recon(args) -> int:
    cfg = config_mod.load(args.config)
    store = Store(cfg.db_path)
    stages = tuple(args.stages.split(",")) if args.stages else ("subdomains", "httpx", "nuclei")
    run = run_recon(cfg, store, args.handle, args.domain, dry_run=not args.live, stages=stages)
    _emit(run.as_dict(), args.json)
    return 0


def cmd_probe(args) -> int:
    from .recon import probe_targets

    cfg = config_mod.load(args.config)
    store = Store(cfg.db_path)
    rows = store.scopes(args.handle, bounty_only=args.bounty_only)
    urls = [r["asset_identifier"] for r in rows if (r["asset_type"] or "").upper() == "URL"]
    if args.url:
        urls = args.url
    if not urls:
        print("no URL scopes cached for this program")
        return 1

    rate = cfg.rate_for(args.handle).requests_per_second
    results = probe_targets(
        store, args.handle, urls,
        rate=args.rate or rate,
        timeout=args.timeout,
        limit=args.limit,
    )
    payload = [r.as_dict() for r in results]
    if args.json:
        _emit(payload, True)
    else:
        for r in results:
            status = r.status if r.status else "ERR"
            print(f"{str(status):5s} {r.url[:60]:60s} {r.title[:50]}")
            if r.error:
                print(f"      ! {r.error[:100]}")
    return 0


def cmd_mail(args) -> int:
    from .guerrilla import make_mailbox
    from .mailtm import MailError

    try:
        mail = make_mailbox(args.provider)
        if args.list:
            _emit({"provider": getattr(mail, "provider", "?"), "domains": mail.domains()}, args.json)
            return 0
        acct = mail.create_account()
    except MailError as exc:
        print(f"mailbox: {exc}", file=sys.stderr)
        return 5
    payload = acct.as_dict()
    payload["password"] = acct.password
    _emit(payload, args.json)
    Path("accounts").mkdir(exist_ok=True)
    Path("accounts/mailbox.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return 0


def _capsolver_key() -> str:
    cfg = config_mod.load("config.toml")
    key = getattr(cfg, "capsolver_key", "") or ""
    if key:
        return key
    import os

    return os.environ.get("CAPSOLVER_KEY", "")


def cmd_solve(args) -> int:
    from .capsolver import CapSolver, SolverError

    try:
        solver = CapSolver(args.key or _capsolver_key())
        balance = solver.balance()
    except SolverError as exc:
        print(f"capsolver: {exc}", file=sys.stderr)
        return 6
    _emit({"balance_usd": balance, "task_types": [
        "ReCaptchaV2TaskProxyLess", "ReCaptchaV2EnterpriseTaskProxyLess",
        "ReCaptchaV3TaskProxyLess", "AntiTurnstileTaskProxyLess", "HCaptchaTaskProxyLess",
    ]}, args.json)
    return 0


def cmd_provision(args) -> int:
    import asyncio

    from .capsolver import CapSolver
    from .guerrilla import make_mailbox
    from .provision import Provisioner, save_credentials

    if not args.yes:
        print("refusing to provision without --yes (this creates a real account)", file=sys.stderr)
        return 7

    try:
        solver = CapSolver(args.key or _capsolver_key())
        balance = solver.balance()
    except Exception as exc:  # noqa: BLE001
        print(f"capsolver: {exc}", file=sys.stderr)
        return 6
    print("capsolver balance: %.4f" % balance)

    try:
        mail = make_mailbox(args.provider)
    except Exception as exc:  # noqa: BLE001
        print(f"mailbox: {exc}", file=sys.stderr)
        return 5
    print("mailbox provider: " + getattr(mail, "provider", "?"))

    prov = Provisioner(mail, solver, headless=not args.headed, slow_mo=args.slow_mo)
    result = asyncio.run(prov.run(stop_before_submit=args.dry_run))

    _emit(result.as_dict(), args.json)
    if result.ok:
        path = save_credentials(result)
        print(f"credentials saved: {path}")
    return 0 if result.ok else 1


def cmd_report(args) -> int:
    from .reportgen import coverage, generate

    cfg = config_mod.load(args.config)
    store = Store(cfg.db_path)
    bundle = generate(store, args.out)
    payload = bundle.as_dict()
    payload["coverage"] = coverage(store)
    _emit(payload, args.json)
    print("written: " + str(bundle.path))
    return 0


def cmd_auto(args) -> int:
    if args.action == "list":
        payload = automation.list_jobs()
        if args.json:
            _emit(payload, True)
        else:
            for row in payload:
                last = row["last"] or {}
                state = last.get("summary", {}).get("__none__", "never run") if last else "never run"
                print(f"{row['job']:10s} {last.get('finished_at', '-') if last else 'never run'}")
        return 0

    if args.action == "status":
        latest = {name: automation.read_latest(name) for name in automation.JOBS}
        _emit(latest, args.json)
        return 0

    handles = args.programs.split(",") if args.programs else None
    result = automation.run(
        args.job,
        config_path=args.config,
        handles=handles,
        live=not args.dry_run,
        lock=not args.no_lock,
    )
    if args.json:
        _emit(result.as_dict(), True)
    else:
        print(result.headline())
        for line in result.actions:
            print(f"  - {line}")
        for line in result.warnings:
            print(f"  ! {line}")
        for line in result.blocked:
            print(f"  x {line}")
    return 0 if result.ok and not result.blocked else 1


def cmd_earnings(args) -> int:
    cfg = config_mod.load(args.config)
    client = _client(cfg, force_dry_run=False)
    _emit(client.earnings(), args.json)
    return 0


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                        help="machine-readable output")
    common.add_argument("--verbose", "-v", action="store_true", default=argparse.SUPPRESS)

    parser = argparse.ArgumentParser(prog="h1ops", description="HackerOne operations toolkit")
    parser.add_argument("--config", default="config.toml", help="path to config.toml")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--verbose", "-v", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("doctor", help="show local configuration state", parents=[common])
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("programs", help="list cached programs", parents=[common])
    p.add_argument("--sync", action="store_true", help="refresh from the API first")
    p.set_defaults(func=cmd_programs)

    p = sub.add_parser("sync", help="pull scopes and exclusions for a program", parents=[common])
    p.add_argument("handle", nargs="?", help="program handle")
    p.add_argument("--all", action="store_true", help="sync every joined program")
    p.add_argument("--export", help="also export target files into this directory")
    p.set_defaults(func=cmd_sync)

    p = sub.add_parser("scopes", help="show cached scopes for a program", parents=[common])
    p.add_argument("handle")
    p.add_argument("--bounty-only", action="store_true")
    p.add_argument("--export", help="write per-asset-type target files here")
    p.set_defaults(func=cmd_scopes)

    p = sub.add_parser("hacktivity", help="search disclosed reports for duplicates", parents=[common])
    p.add_argument("handle")
    p.add_argument("--title", required=True, help="working title to match against")
    p.add_argument("--query", help="override the generated Lucene query")
    p.add_argument("--pages", type=int, default=2)
    p.set_defaults(func=cmd_hacktivity)

    p = sub.add_parser("draft", help="build a local report draft", parents=[common])
    p.add_argument("--handle", required=True)
    p.add_argument("--title", required=True)
    p.add_argument("--summary", required=True)
    p.add_argument("--asset", required=True)
    p.add_argument("--steps", nargs="+", required=True)
    p.add_argument("--poc", required=True)
    p.add_argument("--impact", required=True)
    p.add_argument("--remediation", required=True)
    p.add_argument("--cvss", required=True, help="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    p.add_argument("--scope-type", default="URL")
    p.add_argument("--auth", default="yes")
    p.add_argument("--weakness", type=int)
    p.add_argument("--scope-id", type=int)
    p.add_argument("--vuln-class", default="web")
    p.add_argument("--out")
    p.set_defaults(func=cmd_draft)

    p = sub.add_parser("submit", help="submit a stored draft", parents=[common])
    p.add_argument("finding", type=int)
    p.add_argument("--live", action="store_true", help="actually call the API")
    p.add_argument("--confirm", action="store_true", help="acknowledge the submission")
    p.add_argument("--direct", action="store_true", help="single-step create instead of intent then submit")
    p.set_defaults(func=cmd_submit)

    p = sub.add_parser("status", help="local pipeline status", parents=[common])
    p.add_argument("--handle")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("recon", help="run scope-driven recon stages", parents=[common])
    p.add_argument("handle")
    p.add_argument("domain")
    p.add_argument("--stages", default="subdomains,httpx,nuclei")
    p.add_argument("--live", action="store_true", help="execute the external tools")
    p.set_defaults(func=cmd_recon)

    p = sub.add_parser("report", help="generate a findings report", parents=[common])
    p.add_argument("--out", default="reports/findings.md")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("mail", help="create a disposable mailbox", parents=[common])
    p.add_argument("--list", action="store_true", help="only list available domains")
    p.add_argument("--provider", default="auto", choices=["auto", "mail.tm", "mail.gw", "guerrillamail"])
    p.set_defaults(func=cmd_mail)

    p = sub.add_parser("solve", help="captcha solver status", parents=[common])
    p.add_argument("--key", help="override client key")
    p.set_defaults(func=cmd_solve)

    p = sub.add_parser("provision", help="create one test account (guarded)", parents=[common])
    p.add_argument("--yes", action="store_true", help="acknowledge real account creation")
    p.add_argument("--dry-run", action="store_true", help="stop before submitting the email step")
    p.add_argument("--headed", action="store_true", help="show the browser window")
    p.add_argument("--slow-mo", type=int, default=0)
    p.add_argument("--key", help="override capsolver client key")
    p.add_argument("--provider", default="auto", choices=["auto", "mail.tm", "mail.gw", "guerrillamail"])
    p.set_defaults(func=cmd_provision)

    p = sub.add_parser("probe", help="passive HTTP probe of in-scope URLs", parents=[common])
    p.add_argument("handle")
    p.add_argument("--url", nargs="*", help="override: explicit URLs instead of cached scopes")
    p.add_argument("--bounty-only", action="store_true")
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--rate", type=float, default=0.0)
    p.add_argument("--timeout", type=float, default=10.0)
    p.set_defaults(func=cmd_probe)

    p = sub.add_parser("auto", help="run unattended jobs used by DSH Automation Tasks", parents=[common])
    p.add_argument("action", choices=["run", "list", "status"])
    p.add_argument("job", nargs="?", help="job name for action=run")
    p.add_argument("--programs", help="comma separated handles; default is every cached program")
    p.add_argument("--dry-run", action="store_true", help="do not execute external recon tools")
    p.add_argument("--no-lock", action="store_true", help="skip the per-job lock")
    p.set_defaults(func=cmd_auto)

    p = sub.add_parser("earnings", help="show account earnings", parents=[common])
    p.set_defaults(func=cmd_earnings)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    try:
        return int(args.func(args) or 0)
    except H1AuthError as exc:
        print(f"auth error: {exc}", file=sys.stderr)
        return 3
    except H1Error as exc:
        print(f"api error: {exc}", file=sys.stderr)
        return 4
    except PolicyViolation as exc:
        print(f"policy: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
