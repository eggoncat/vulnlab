from app.db import get_db


def stored_password(app):
    with app.app_context():
        row = get_db().execute(
            "SELECT password FROM users WHERE username = 'alice'"
        ).fetchone()
        return row["password"]


def test_vulnerable_mode_stores_plaintext(make_app):
    app = make_app(VULN_WEAK_PW=True)
    assert stored_password(app) == "password123"


def test_secure_mode_stores_bcrypt_hash(make_app):
    app = make_app(VULN_WEAK_PW=False)
    stored = stored_password(app)
    assert stored != "password123"
    assert stored.startswith("$2b$")


def test_login_works_in_both_modes(make_app):
    for flag in (True, False):
        client = make_app(VULN_WEAK_PW=flag).test_client()
        resp = client.post("/login", data={"username": "alice", "password": "password123"})
        assert resp.status_code == 302  # redirected = logged in