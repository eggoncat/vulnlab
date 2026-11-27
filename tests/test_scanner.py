import json

import pytest

from scanner.models import Severity
from scanner.report import write_reports
from scanner.scope import ScopedSession, ScopeError, validate_target
from scanner.sentinel_scan import run_scan

ALL_VULN = dict(VULN_SQLI=True, VULN_IDOR=True, VULN_XSS=True, VULN_WEAK_PW=True,
                VULN_HEADERS=True, VULN_COOKIES=True, VULN_EXPOSED=True)
ALL_SECURE = {k: False for k in ALL_VULN}


def non_info_ids(result):
    return {f.id for f in result.findings if f.severity != Severity.INFO}


# --- scope guard (no network needed) ---

@pytest.mark.parametrize("url", ["http://localhost:8000", "http://127.0.0.1:8000",
                                 "http://[::1]:8000"])
def test_local_targets_allowed(url):
    assert validate_target(url).startswith("http://")


@pytest.mark.parametrize("url", ["http://example.com", "http://localhost.evil.com:8000",
                                 "http://localhost@evil.com", "ftp://localhost",
                                 "http://192.168.1.10:8000", "localhost:8000"])
def test_non_local_targets_refused(url):
    with pytest.raises(ScopeError):
        validate_target(url)


def test_session_refuses_external_urls():
    with pytest.raises(ScopeError):
        ScopedSession().get("http://example.com/")


# --- scanning the lab ---

def test_vulnerable_lab_is_flagged(live_server):
    result = run_scan(live_server(**ALL_VULN))
    ids = {f.id for f in result.findings}
    assert {"SQLI-BOOLEAN", "SQLI-ERROR", "XSS-STORED", "EXPOSED-DEBUG-INFO", "HDR-CSP",
            "HDR-XFO", "HDR-XCTO", "HDR-REFERRER", "COOKIE-HTTPONLY", "COOKIE-SAMESITE",
            "VERSION-SERVER"} <= ids
    counts = result.counts()
    assert counts["Critical"] == 1 and counts["High"] == 2
    assert counts["Medium"] == 4 and counts["Low"] == 4


def test_secure_lab_has_only_informational_findings(live_server):
    result = run_scan(live_server(**ALL_SECURE))
    assert non_info_ids(result) == set()


@pytest.mark.parametrize("flag, expected", [
    ("VULN_SQLI", {"SQLI-BOOLEAN", "SQLI-ERROR"}),
    ("VULN_XSS", {"XSS-STORED", "HDR-CSP"}),
    ("VULN_HEADERS", {"HDR-XCTO", "HDR-REFERRER", "VERSION-SERVER"}),
    ("VULN_COOKIES", {"COOKIE-HTTPONLY", "COOKIE-SAMESITE"}),
    ("VULN_EXPOSED", {"EXPOSED-DEBUG-INFO"}),
    # Not detectable by a black-box scanner; covered by pytest and code review instead.
    ("VULN_IDOR", set()),
    ("VULN_WEAK_PW", set()),
])
def test_each_flag_maps_to_expected_findings(live_server, flag, expected):
    result = run_scan(live_server(**{**ALL_SECURE, flag: True}))
    assert non_info_ids(result) == expected


# --- behaviour and reports ---

def test_no_write_skips_xss_check(live_server):
    result = run_scan(live_server(**ALL_VULN), allow_write=False)
    assert "XSS-STORED" not in {f.id for f in result.findings}
    assert any("no-write" in n for n in result.notes)


def test_failed_login_is_reported_not_fatal(live_server):
    result = run_scan(live_server(**ALL_VULN), password="wrong-password")
    assert any("Login" in n for n in result.notes)
    assert "HDR-CSP" in {f.id for f in result.findings}  # unauthenticated checks still ran


def test_reports_are_written_and_safe(live_server, tmp_path):
    result = run_scan(live_server(**ALL_VULN))
    json_path, html_path = write_reports(result, tmp_path, "before-fix")

    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["summary"]["Critical"] == 1
    assert len(data["findings"]) == len(result.findings)
    assert "session=" not in json_path.read_text(encoding="utf-8")  # no cookie values

    html = html_path.read_text(encoding="utf-8")
    assert "Security Scan Report" in html
    assert "<b data-sentinel" not in html  # report content is escaped