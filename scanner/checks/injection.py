import re
import secrets

from scanner.models import Finding, Severity

A03 = "A03:2021 Injection"
SQL_ERROR = re.compile(
    r"database error|sqlite|sql syntax|syntax error|unrecognized token|"
    r"operationalerror|unclosed quotation", re.I)
RESULT_ROW = re.compile(r"<tr>\s*<td>")  # data rows only (the 'no users' row has a colspan)


def run(ctx):
    if ctx.auth is None:
        ctx.notes.append("Injection checks skipped: no authenticated session.")
        return []
    findings = _check_sqli(ctx)
    if ctx.allow_write:
        findings += _check_stored_xss(ctx)
    else:
        ctx.notes.append("Stored XSS check skipped (--no-write).")
    return findings


def _search(ctx, term):
    return ctx.auth.get(f"{ctx.base_url}/search", params={"user": term})


def _check_sqli(ctx):
    findings = []
    url = f"{ctx.base_url}/search"

    baseline = _search(ctx, "zz" + secrets.token_hex(4))  # should match nobody
    baseline_rows = len(RESULT_ROW.findall(baseline.text))

    error_resp = _search(ctx, "'")
    match = SQL_ERROR.search(error_resp.text)
    if match:
        findings.append(Finding(
            id="SQLI-ERROR", title="Verbose database error returned for malformed input",
            severity=Severity.MEDIUM, owasp=A03, cwe="CWE-209",
            description="A single quote in the search box produced a raw database error. "
                        "This leaks internals and indicates the input reaches the SQL unfiltered.",
            evidence=f"Input ' produced a response containing '{match.group(0)}' "
                     f"(HTTP {error_resp.status_code}).",
            remediation="Use parameterised queries, and show generic error messages while "
                        "logging details server-side.",
            url=url))

    probe = _search(ctx, "' OR 1=1--")
    probe_rows = len(RESULT_ROW.findall(probe.text))
    if baseline.status_code == 200 and baseline_rows == 0 and probe_rows > 0:
        findings.append(Finding(
            id="SQLI-BOOLEAN", title="SQL injection indicator on /search (boolean-based)",
            severity=Severity.CRITICAL, owasp=A03, cwe="CWE-89",
            description="Input changed the logic of the SQL query: a search that matches "
                        "nobody returned rows once SQL syntax was added.",
            evidence=f"A search that should match nothing returned {baseline_rows} rows; "
                     f"the payload ' OR 1=1-- returned {probe_rows}.",
            remediation="Replace string concatenation with parameterised queries "
                        "(placeholders), so input is only ever treated as data.",
            url=url))
    return findings


def _check_stored_xss(ctx):
    url = f"{ctx.base_url}/comments"
    token = secrets.token_hex(4)
    marker = f'<b data-sentinel="{token}">sentinel-test</b>'  # harmless: no script

    posted = ctx.auth.post(url, data={"body": marker})
    if posted.status_code not in (200, 302):
        ctx.notes.append(f"Stored XSS check inconclusive: POST /comments returned {posted.status_code}.")
        return []

    page = ctx.auth.get(url)
    if marker in page.text:
        return [Finding(
            id="XSS-STORED", title="Stored XSS: user comments rendered without encoding",
            severity=Severity.HIGH, owasp=A03, cwe="CWE-79",
            description="A harmless HTML tag submitted as a comment came back as live HTML, "
                        "so a script submitted the same way would run in every viewer's browser.",
            evidence="A test comment containing an HTML tag was returned unescaped by "
                     "GET /comments (one test comment is left in the lab database).",
            remediation="Encode output for the HTML context (template autoescaping), and add "
                        "a Content-Security-Policy as defence in depth.",
            url=url)]
    return []