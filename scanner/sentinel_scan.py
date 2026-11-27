#!/usr/bin/env python3
"""Sentinel: a small security scanner built for the local FakeBank lab app only."""
import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

# Lets `python scanner/sentinel_scan.py ...` work as well as `import scanner...` in tests.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import requests  # noqa: E402

from scanner.checks import ALL_CHECKS  # noqa: E402
from scanner.models import SEVERITY_ORDER, ScanContext, ScanResult  # noqa: E402
from scanner.report import write_reports  # noqa: E402
from scanner.scope import ScopedSession, ScopeError, validate_target  # noqa: E402

DEFAULT_USER = "alice"          # lab-only test account from seed.py
DEFAULT_PASSWORD = "password123"


class ScanError(Exception):
    pass


def authenticate(ctx, username, password):
    session = ScopedSession(ctx.timeout)
    resp = session.post(f"{ctx.base_url}/login",
                        data={"username": username, "password": password})
    if resp.status_code == 302 and len(session.cookies) > 0:
        ctx.auth = session
        ctx.login_set_cookies = resp.raw.headers.getlist("Set-Cookie")
    else:
        ctx.notes.append("Login with the lab credentials failed, so the cookie, injection "
                         "and XSS checks were skipped.")


def run_scan(target, username=DEFAULT_USER, password=DEFAULT_PASSWORD,
             allow_write=True, timeout=5):
    base = validate_target(target)  # raises ScopeError for anything non-local
    anon = ScopedSession(timeout)
    try:
        anon.get(base + "/")
    except requests.RequestException as exc:
        raise ScanError(f"Could not reach {base}. Is the lab app running? ({exc.__class__.__name__})")

    ctx = ScanContext(base_url=base, anon=anon, timeout=timeout, allow_write=allow_write)
    authenticate(ctx, username, password)

    result = ScanResult(target=base,
                        started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    for check in ALL_CHECKS:
        try:
            result.findings.extend(check.run(ctx))
        except requests.RequestException as exc:
            ctx.notes.append(f"Check '{check.__name__.rsplit('.', 1)[-1]}' failed: "
                             f"{exc.__class__.__name__}")

    result.findings.sort(key=lambda f: (f.severity.rank, f.id))
    result.notes = ctx.notes
    return result


def print_summary(result, paths):
    print(f"\nSentinel scan of {result.target}\n")
    for f in result.findings:
        print(f"[{f.severity.value.upper():8}] {f.id:20} {f.title}")
    for note in result.notes:
        print(f"Note: {note}")
    counts = result.counts()
    print("\nSecurity Scan Complete")
    for sev in SEVERITY_ORDER:
        print(f"  {sev.value + ':':10} {counts[sev.value]}")
    print("\nReports written:")
    for p in paths:
        print(f"  {p}")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Sentinel: security scanner for the local FakeBank lab app (localhost only).")
    parser.add_argument("target", help="Lab app base URL, e.g. http://localhost:8000")
    parser.add_argument("--username", default=DEFAULT_USER, help="Lab test account")
    parser.add_argument("--password", default=DEFAULT_PASSWORD, help="Lab test password")
    parser.add_argument("--no-write", action="store_true",
                        help="Skip checks that submit data (stored XSS test comment)")
    parser.add_argument("--output-dir", default=str(Path(__file__).parent / "reports"))
    parser.add_argument("--label", help="Report file name without extension (e.g. before-fix)")
    parser.add_argument("--fail-on", choices=[s.value.lower() for s in SEVERITY_ORDER],
                        help="Exit with code 1 if any finding is at or above this severity")
    args = parser.parse_args(argv)

    try:
        result = run_scan(args.target, args.username, args.password,
                          allow_write=not args.no_write)
    except ScopeError as exc:
        print(f"Refusing to scan: {exc}", file=sys.stderr)
        return 2
    except ScanError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    paths = write_reports(result, args.output_dir, args.label)
    print_summary(result, paths)

    if args.fail_on:
        threshold = next(s for s in SEVERITY_ORDER if s.value.lower() == args.fail_on)
        if any(f.severity.rank <= threshold.rank for f in result.findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())