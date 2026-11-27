from tests.test_idor import login


def search(client, term):
    return client.get("/search", query_string={"user": term})


def test_normal_search_works_in_both_modes(make_app):
    for flag in (True, False):
        client = make_app(VULN_SQLI=flag).test_client()
        login(client)
        resp = search(client, "ali")
        assert b"Alice Tan" in resp.data
        assert b"Bob Lim" not in resp.data


def test_vulnerable_mode_boolean_injection_returns_all_users(make_app):
    client = make_app(VULN_SQLI=True).test_client()
    login(client)
    resp = search(client, "' OR '1'='1")
    assert b"Alice Tan" in resp.data
    assert b"Bob Lim" in resp.data
    assert b"Carol Ng" in resp.data


def test_vulnerable_mode_union_leaks_passwords(make_app):
    client = make_app(VULN_SQLI=True, VULN_WEAK_PW=True).test_client()
    login(client)
    resp = search(client, "x' UNION SELECT id, password, email FROM users--")
    assert b"password123" in resp.data


def test_vulnerable_mode_shows_database_errors(make_app):
    client = make_app(VULN_SQLI=True).test_client()
    login(client)
    resp = search(client, "'")
    assert b"Database error" in resp.data


def test_secure_mode_treats_payloads_as_plain_text(make_app):
    client = make_app(VULN_SQLI=False).test_client()
    login(client)
    for payload in ("' OR '1'='1", "x' UNION SELECT id, password, email FROM users--"):
        resp = search(client, payload)
        assert resp.status_code == 200
        assert b"Bob Lim" not in resp.data
        assert b"password123" not in resp.data


def test_secure_mode_hides_database_errors(make_app):
    client = make_app(VULN_SQLI=False).test_client()
    login(client)
    resp = search(client, "'")
    assert resp.status_code == 200
    assert b"Database error" not in resp.data


def test_search_requires_login(make_app):
    client = make_app().test_client()
    resp = search(client, "ali")
    assert resp.status_code == 302