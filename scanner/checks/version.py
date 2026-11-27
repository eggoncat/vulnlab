import re

from scanner.models import Finding, Severity

VERSION_RE = re.compile(r"\d+(\.\d+)+")
HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version"]


def run(ctx):
    url = ctx.base_url + "/"
    resp = ctx.anon.get(url)
    findings = []
    for name in HEADERS:
        value = resp.headers.get(name)
        if value and VERSION_RE.search(value):
            findings.append(Finding(
                id=f"VERSION-{name.upper()}",
                title=f"Software version disclosed in the {name} header",
                severity=Severity.LOW, owasp="A05:2021 Security Misconfiguration", cwe="CWE-200",
                description="Exact version numbers help an attacker look up known "
                            "vulnerabilities for that release.",
                evidence=f"{name}: {value}",
                remediation=f"Remove or genericise the {name} header at the web server "
                            "or reverse proxy.",
                url=url))
    return findings