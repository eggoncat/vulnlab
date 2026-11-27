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
    
    return app