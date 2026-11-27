import secrets

from scanner.models import Finding, Severity

A05 = "A05:2021 Security Misconfiguration"

# path, severity, title, CWE, optional text the body must start with
CANDIDATES = [
    ("/debug/info", Severity.HIGH, "Debug information endpoint exposed", "CWE-215", None),
    ("/debug", Severity.HIGH, "Debug endpoint exposed", "CWE-215", None),
    ("/console", Severity.HIGH, "Interactive debugger console exposed", "CWE-489", None),
    ("/admin", Severity.HIGH, "Admin area reachable without authentication", "CWE-306", None),
    ("/.env", Severity.CRITICAL, "Environment file downloadable", "CWE-538", None),
    ("/.git/HEAD", Severity.HIGH, "Git metadata exposed", "CWE-538", "ref:"),
    ("/backup.sql", Severity.HIGH, "Database backup downloadable", "CWE-530", None),
    ("/fakebank.db", Severity.CRITICAL, "Database file downloadable", "CWE-538", None),
]


def run(ctx):
    # Some apps return HTTP 200 for every path, which would make every probe a false positive.
    probe = ctx.anon.get(f"{ctx.base_url}/sentinel-{secrets.token_hex(6)}")
    if probe.status_code == 200:
        ctx.notes.append("Exposed-endpoint check skipped: the server returns 200 for unknown "
                         "paths, so results would be unreliable.")
        return []

    findings = []
    for path, severity, title, cwe, marker in CANDIDATES:
        resp = ctx.anon.get(ctx.base_url + path)
        if resp.status_code != 200:
            continue
        if marker and not resp.text.startswith(marker):
            continue
        slug = path.strip("/").replace("/", "-").replace(".", "").upper()
        # Evidence records status and size only, never the body (it may contain secrets).
        findings.append(Finding(
            id=f"EXPOSED-{slug}", title=title, severity=severity, owasp=A05, cwe=cwe,
            description=f"{path} answered without authentication. Debug, backup and "
                        "configuration resources should not be reachable in production.",
            evidence=f"GET {path} returned HTTP 200 ({len(resp.content)} bytes) with no login.",
            remediation="Remove the endpoint or disable it outside development, and restrict "
                        "access to administrative paths.",
            url=ctx.base_url + path))
    return findings