from app.db import get_db


def login(client, username="alice", password="password123"):
    return client.post("/login", data={"username": username, "password": password})


def balance(app, account_id):
    with app.app_context():
        return get_db().execute(
            "SELECT balance FROM accounts WHERE id = ?", (account_id,)
        ).fetchone()["balance"]


def test_own_account_works_in_both_modes(make_app):
    for flag in (True, False):
        client = make_app(VULN_IDOR=flag).test_client()
        login(client)
        resp = client.get("/account/1001")
        assert resp.status_code == 200
        assert b"Alice Tan" in resp.data


def test_vulnerable_mode_exposes_other_users_account(make_app):
    client = make_app(VULN_IDOR=True).test_client()
    login(client)
    resp = client.get("/account/1002")
    assert resp.status_code == 200
    assert b"Bob Lim" in resp.data


def test_vulnerable_mode_exposes_other_users_transactions(make_app):
    client = make_app(VULN_IDOR=True).test_client()
    login(client)
    assert client.get("/account/1002/transactions").status_code == 200


def test_secure_mode_blocks_other_users_account(make_app):
    client = make_app(VULN_IDOR=False).test_client()
    login(client)
    resp = client.get("/account/1002")
    assert resp.status_code == 404
    assert b"Bob Lim" not in resp.data


def test_secure_mode_blocks_other_users_transactions(make_app):
    client = make_app(VULN_IDOR=False).test_client()
    login(client)
    assert client.get("/account/1002/transactions").status_code == 404


def test_anonymous_user_is_redirected_to_login(make_app):
    client = make_app().test_client()
    resp = client.get("/account/1001")
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]