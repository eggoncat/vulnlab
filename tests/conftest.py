import pytest
from app import create_app
from app.db import init_db
from app.seed import seed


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