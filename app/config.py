import os

def vuln(name):
    """A vulnerability is ON unless SECURE_MODE=1 or the flag is set to 0."""
    if os.environ.get("SECURE_MODE") == "1":
        return False
    return os.environ.get(name, "1") == "1"

def load_config():
    return {
        "SECRET_KEY": os.environ.get("SECRET_KEY", "lab-only-secret"),
        "DATABASE": os.environ.get("DATABASE", "fakebank.db"),
        "VULN_SQLI": vuln("VULN_SQLI"),
        "VULN_IDOR": vuln("VULN_IDOR"),
        "VULN_XSS": vuln("VULN_XSS"),
        "VULN_WEAK_PW": vuln("VULN_WEAK_PW"),
        "VULN_HEADERS": vuln("VULN_HEADERS"),
        "VULN_COOKIES": vuln("VULN_COOKIES"),
        "VULN_EXPOSED": vuln("VULN_EXPOSED"),
    }