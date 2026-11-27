from scanner.models import Finding, Severity

A05 = "A05:2021 Security Misconfiguration"


def run(ctx):
    url = ctx.base_url + "/"
    resp = ctx.anon.get(url)
    h = resp.headers  # case-insensitive
    csp = h.get("Content-Security-Policy", "")
    findings = []

    if not csp:
        findings.append(Finding(
            id="HDR-CSP", title="Missing Content-Security-Policy header",
            severity=Severity.MEDIUM, owasp=A05, cwe="CWE-693",
            description="Without a CSP the browser has no second line of defence if an "
                        "injection flaw such as XSS exists.",
            evidence="No Content-Security-Policy header in the response to GET /.",
            remediation="Send a restrictive policy, e.g. default-src 'self'; "
                        "script-src 'self'; object-src 'none'; frame-ancestors 'none'.",
            url=url))

    if "x-frame-options" not in h and "frame-ancestors" not in csp.lower():
        findings.append(Finding(
            id="HDR-XFO", title="Page can be embedded in a frame (clickjacking)",
            severity=Severity.MEDIUM, owasp=A05, cwe="CWE-1021",
            description="Neither X-Frame-Options nor a CSP frame-ancestors directive is set, "
                        "so another site can load this page in an invisible frame.",
            evidence="No X-Frame-Options header and no frame-ancestors directive.",
            remediation="Send X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
            url=url))

    if h.get("X-Content-Type-Options", "").lower() != "nosniff":
        findings.append(Finding(
            id="HDR-XCTO", title="Missing X-Content-Type-Options: nosniff",
            severity=Severity.LOW, owasp=A05, cwe="CWE-693",
            description="Browsers may guess content types and treat data as executable content.",
            evidence="X-Content-Type-Options header absent or not 'nosniff'.",
            remediation="Send X-Content-Type-Options: nosniff on all responses.",
            url=url))

    if "referrer-policy" not in h:
        findings.append(Finding(
            id="HDR-REFERRER", title="Missing Referrer-Policy header",
            severity=Severity.LOW, owasp=A05, cwe="CWE-200",
            description="Full URLs (which can contain identifiers) may leak to other sites "
                        "through the Referer header.",
            evidence="No Referrer-Policy header in the response.",
            remediation="Send Referrer-Policy: same-origin (or stricter).",
            url=url))

    if "strict-transport-security" not in h:
        https = ctx.base_url.startswith("https://")
        findings.append(Finding(
            id="HDR-HSTS", title="Missing Strict-Transport-Security header",
            severity=Severity.MEDIUM if https else Severity.INFO,
            owasp=A05, cwe="CWE-319",
            description="HSTS tells browsers to always use HTTPS for this site."
                        + ("" if https else " It only applies over HTTPS, so on this "
                           "plain-HTTP local lab it is informational."),
            evidence="No Strict-Transport-Security header in the response.",
            remediation="When serving over HTTPS, send Strict-Transport-Security: "
                        "max-age=31536000; includeSubDomains.",
            url=url))

    return findings