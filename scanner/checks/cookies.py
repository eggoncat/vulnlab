from scanner.models import Finding, Severity

A05 = "A05:2021 Security Misconfiguration"


def parse_set_cookie(raw: str):
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0]
    attrs = {}
    for part in parts[1:]:
        key, _, value = part.partition("=")
        attrs[key.strip().lower()] = value.strip()
    return name, attrs


def run(ctx):
    if not ctx.login_set_cookies:
        ctx.notes.append("Cookie checks skipped: no Set-Cookie header was received at login.")
        return []

    findings = []
    https = ctx.base_url.startswith("https://")
    url = ctx.base_url + "/login"

    for raw in ctx.login_set_cookies:
        name, attrs = parse_set_cookie(raw)
        # Evidence lists attribute names only; the cookie VALUE is a session token
        # and must never end up in a report.
        shown = ", ".join(sorted(attrs)) or "none"

        if "httponly" not in attrs:
            findings.append(Finding(
                id="COOKIE-HTTPONLY", title=f"Cookie '{name}' is missing the HttpOnly flag",
                severity=Severity.MEDIUM, owasp=A05, cwe="CWE-1004",
                description="JavaScript running on the page can read this cookie, so an XSS "
                            "flaw could steal the session.",
                evidence=f"Cookie attributes present: {shown}.",
                remediation="Set the HttpOnly attribute on session cookies.", url=url))

        if attrs.get("samesite", "").lower() in ("", "none"):
            findings.append(Finding(
                id="COOKIE-SAMESITE", title=f"Cookie '{name}' has no SameSite restriction",
                severity=Severity.LOW, owasp=A05, cwe="CWE-1275",
                description="The browser will send this cookie on cross-site requests, which "
                            "makes cross-site request forgery easier.",
                evidence=f"Cookie attributes present: {shown}.",
                remediation="Set SameSite=Lax (or Strict) on session cookies.", url=url))

        if "secure" not in attrs:
            findings.append(Finding(
                id="COOKIE-SECURE", title=f"Cookie '{name}' is missing the Secure flag",
                severity=Severity.MEDIUM if https else Severity.INFO,
                owasp=A05, cwe="CWE-614",
                description="Without Secure, the cookie can be sent over unencrypted HTTP."
                            + ("" if https else " The lab runs on plain HTTP, so this is "
                               "informational here."),
                evidence=f"Cookie attributes present: {shown}.",
                remediation="Serve the site over HTTPS and set the Secure attribute.", url=url))

    return findings