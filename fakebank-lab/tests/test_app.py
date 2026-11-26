from app import create_app


def test_homepage_renders():
    client = create_app().test_client()

    response = client.get("/")

    assert response.status_code == 200
    assert b"Fakebank Lab" in response.data
