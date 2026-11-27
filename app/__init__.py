from flask import Flask, abort, jsonify

from .config import load_config
from . import db


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(load_config())
    if test_config:
        app.config.update(test_config)  # lets pytest flip flags per test

    # Session cookie flags.
    # VULNERABLE (CWE-1004): JavaScript can read the cookie, and no SameSite policy is set.
    # FIXED: HttpOnly hides it from scripts; SameSite=Lax limits cross-site sending.
    # (Secure is left off because the lab runs over plain HTTP; it needs HTTPS.)
    app.config["SESSION_COOKIE_HTTPONLY"] = not app.config["VULN_COOKIES"]
    app.config["SESSION_COOKIE_SAMESITE"] = None if app.config["VULN_COOKIES"] else "Lax"

    app.teardown_appcontext(db.close_db)

    @app.cli.command("init-db")
    def init_db_command():
        db.init_db()
        print("Database initialised.")

    @app.cli.command("seed-db")
    def seed_db_command():
        from .seed import seed
        seed()
        print("Database seeded.")

    @app.route("/health")
    def health():
        return {"status": "ok"}

    @app.route("/debug/info")
    def debug_info():
        if not app.config["VULN_EXPOSED"]:
            abort(404)
        # VULNERABLE (CWE-215, CWE-200): a leftover debug endpoint leaking configuration.
        # Flask signs session cookies with SECRET_KEY, so leaking it is serious in real life.
        return jsonify(debug=True, secret_key=app.config["SECRET_KEY"],
                       database=app.config["DATABASE"])

    from . import auth, accounts, search, comments, profile
    for module in (auth, accounts, search, comments, profile):
        app.register_blueprint(module.bp)

    @app.after_request
    def set_security_headers(resp):
        if not app.config["VULN_XSS"]:
            resp.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self'; object-src 'none'; "
                "base-uri 'none'; frame-ancestors 'none'"
            )
        if not app.config["VULN_HEADERS"]:
            # FIXED: standard hardening headers, and no version in the Server header
            resp.headers["X-Content-Type-Options"] = "nosniff"
            resp.headers["X-Frame-Options"] = "DENY"
            resp.headers["Referrer-Policy"] = "same-origin"
        return resp

    return app