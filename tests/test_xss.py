from tests.test_idor import login

PAYLOAD = "<script>alert(1)</script>"


def post_comment(client, body):
    return client.post("/comments", data={"body": body})


def test_comments_work_in_both_modes(make_app):
    for flag in (True, False):
        client = make_app(VULN_XSS=flag).test_client()
        login(client)
        post_comment(client, "Hello from Alice")
        resp = client.get("/comments")
        assert b"Hello from Alice" in resp.data


def test_vulnerable_mode_renders_script_unescaped(make_app):
    client = make_app(VULN_XSS=True).test_client()
    login(client)
    post_comment(client, PAYLOAD)
    resp = client.get("/comments")
    assert PAYLOAD.encode() in resp.data  # raw HTML reaches the browser


def test_vulnerable_mode_payload_hits_other_users(make_app):
    app = make_app(VULN_XSS=True)
    alice = app.test_client()
    login(alice)
    post_comment(alice, PAYLOAD)

    bob = app.test_client()
    login(bob, "bob", "hunter2")
    assert PAYLOAD.encode() in bob.get("/comments").data  # stored XSS


def test_secure_mode_escapes_script(make_app):
    client = make_app(VULN_XSS=False).test_client()
    login(client)
    post_comment(client, PAYLOAD)
    resp = client.get("/comments")
    assert PAYLOAD.encode() not in resp.data
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in resp.data


def test_secure_mode_sends_csp_header(make_app):
    client = make_app(VULN_XSS=False).test_client()
    resp = client.get("/login")
    csp = resp.headers.get("Content-Security-Policy", "")
    assert "script-src 'self'" in csp


def test_vulnerable_mode_has_no_csp_header(make_app):
    client = make_app(VULN_XSS=True).test_client()
    resp = client.get("/login")
    assert "Content-Security-Policy" not in resp.headers


def test_comments_require_login(make_app):
    client = make_app().test_client()
    resp = client.get("/comments")
    assert resp.status_code == 302