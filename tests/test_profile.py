from app.db import get_db
from tests.test_idor import login


def test_update_profile(make_app):
    app = make_app()
    client = app.test_client()
    login(client)
    client.post("/profile", data={"full_name": "Alice T.", "email": "new@example.test"})
    with app.app_context():
        row = get_db().execute("SELECT full_name, email FROM users WHERE id = 1").fetchone()
    assert row["full_name"] == "Alice T."
    assert row["email"] == "new@example.test"


def test_profile_update_only_affects_logged_in_user(make_app):
    app = make_app()
    client = app.test_client()
    login(client)
    client.post("/profile", data={"full_name": "Changed", "email": "a@example.test", "id": "2"})
    with app.app_context():
        bob = get_db().execute("SELECT full_name FROM users WHERE id = 2").fetchone()
    assert bob["full_name"] == "Bob Lim"


def test_profile_requires_login(make_app):
    resp = make_app().test_client().get("/profile")
    assert resp.status_code == 302