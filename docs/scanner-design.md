# Sentinel Scanner Design

## Purpose and workflow

Sentinel is a small, signature-based scanner built for this FakeBank lab. It
checks the configured target, requests the home page, and attempts the seeded
lab login before running authenticated checks. Findings include a severity,
OWASP/CWE references, evidence, and remediation; the scanner writes JSON and
HTML reports.

## Scope enforcement

The target validator accepts only HTTP or HTTPS URLs whose host is exactly
`localhost`, `127.0.0.1`, or `::1`. Sentinel checks the initial target before
scanning and its `ScopedSession` validates every request URL as well. Requests
have a timeout, do not follow redirects, and ignore proxy settings from the
environment. This prevents a redirect or proxy configuration from silently
moving the scanner outside the intended local lab.

This is an application-level guard, not a network sandbox. It is not a
substitute for running the lab in an isolated environment, and it does not
make the intentionally vulnerable app safe to expose publicly.

## Indicators, not exploitation

The SQL injection check compares a random no-match baseline with a quote and a
boolean-condition probe. It looks for a changed result count and database
error indicators; it does not attempt arbitrary statements or destructive
operations. The stored-XSS check posts a harmless `<b>` marker and checks
whether it comes back unescaped; it does not submit or execute JavaScript.
Because that check posts a comment, scanning is a write operation by default;
`--no-write` skips it.

The scanner also checks response headers, session-cookie attribute names,
version-bearing headers, and a short list of known exposed paths. It is
designed to identify indicators for this app, not to prove that a target is
secure.

## Soft-404 baseline

Before probing candidate exposed paths, Sentinel requests a random,
nonexistent path. If that path returns HTTP 200, the application may be using a
soft-404 page that returns success for every URL. Sentinel skips the exposed
endpoint check in that case instead of treating every candidate as exposed.
This avoids obvious false positives, but can also mean a real path is not
reported when an app's not-found behavior is ambiguous.

## Evidence handling

Reports are designed not to retain secrets. The exposed-path check records the
path, status code, and response size rather than the response body. Cookie
evidence records attribute names only, never the session-cookie value.
Finding evidence is capped at 400 characters, and the HTML report uses Jinja
autoescaping for report content. Version findings intentionally include the
version-bearing header value because that disclosure is the finding.

These safeguards reduce accidental disclosure in reports; review report
contents before sharing them.

## Unexpected version-header finding

While building the checks, Sentinel found a version disclosure I had not
planned to test: the development server's `Server` header identified
Werkzeug and Python versions. I fixed it at the server layer, not by filtering
the scanner's output: the custom request handler in
[`app/serving.py`](../app/serving.py) returns a generic `FakeBank` server name
when header vulnerabilities are disabled. The scanner still reports a
version-bearing header in vulnerable mode.

## Limitations

- Checks are signatures and heuristics for known routes and response shapes;
  they can produce false positives and false negatives.
- The scanner does not detect IDOR or weak password storage. Those require
  multi-user authorization tests or code/database inspection.
- It does not crawl the app, discover arbitrary routes, fuzz all inputs, or
  assess business logic comprehensively.
- The XSS check only detects the stored markup behavior it probes; it does not
  cover every reflected or DOM-based context.
- The exposed-path list is finite. A 200 response is only treated as exposed
  when it passes the check's response conditions.
- The lab runs over plain HTTP. Missing `Secure` and HSTS headers are
  informational in that context; the scanner does not assess a production TLS
  deployment.
- The lab has no CSRF protection or login rate limiting, and these are not
  covered as complete controls by the scanner.