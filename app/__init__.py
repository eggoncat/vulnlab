from flask import Flask
from .config import load_config
from . import db

def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(load_config())
    if test_config:
        app.config.update(test_config)   # lets pytest flip flags per test

    app.teardown_appcontext(db.close_db)

    @app.cli.command("init-db")
    def init_db_command():
        db.init_db()
        print("Database initialised.")

    @app.route("/health")
    def health():
        return {"status": "ok"}

    from . import auth
    app.register_blueprint(auth.bp)

    @app.cli.command("seed-db")
    def seed_db_command():
        from .seed import seed
        seed()
        print("Database seeded.")

    from . import accounts
    app.register_blueprint(accounts.bp)

    from . import search
    app.register_blueprint(search.bp)

    from . import comments
    app.register_blueprint(comments.bp)

    @app.after_request
    def set_security_headers(resp):
        if not app.config["VULN_XSS"]:
            # FIXED (defence in depth): even if an injection slipped through,
            # the browser refuses to run inline scripts or load outside scripts.
            resp.headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                "script-src 'self'; "
                "object-src 'none'; "
                "base-uri 'none'; "
                "frame-ancestors 'none'"
            )
        return resp

    from . import profile
    app.register_blueprint(profile.bp)
    
    return app