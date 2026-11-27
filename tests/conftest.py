import threading

import pytest
from werkzeug.serving import make_server

from app import create_app
from app.db import init_db
from app.seed import seed
from app.serving import handler_for


@pytest.fixture
def make_app(tmp_path):
    def _make(**flags):
        app = create_app({
            "TESTING": True,
            "DATABASE": str(tmp_path / "test.db"),
            **flags,
        })
        with app.app_context():
            init_db()
            seed()
        return app
    return _make


@pytest.fixture
def live_server(make_app):
    """Runs the lab app on a random free port on 127.0.0.1 and returns its URL."""
    servers = []

    def _start(**flags):
        app = make_app(**flags)
        server = make_server("127.0.0.1", 0, app, threaded=True,
                             request_handler=handler_for(app))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_port}"

    yield _start
    for server in servers:
        server.shutdown()