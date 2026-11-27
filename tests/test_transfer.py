from tests.test_idor import login, balance


def post_transfer(client, frm, to, amount):
    return client.post("/transfer", data={
        "from_account": frm, "to_account": to, "amount": amount, "note": "test",
    })


def test_successful_transfer_moves_money(make_app):
    app = make_app()
    client = app.test_client()
    login(client)
    post_transfer(client, 1001, 1002, "100")
    assert balance(app, 1001) == 4900.0
    assert balance(app, 1002) == 3100.0


def test_cannot_transfer_from_someone_elses_account(make_app):
    app = make_app(VULN_IDOR=True)  # still blocked even in vulnerable mode
    client = app.test_client()
    login(client)
    post_transfer(client, 1002, 1001, "100")
    assert balance(app, 1002) == 3000.0


def test_negative_amount_rejected(make_app):
    app = make_app()
    client = app.test_client()
    login(client)
    post_transfer(client, 1001, 1002, "-500")
    assert balance(app, 1001) == 5000.0
    assert balance(app, 1002) == 3000.0


def test_insufficient_funds_rejected(make_app):
    app = make_app()
    client = app.test_client()
    login(client)
    post_transfer(client, 1001, 1002, "999999")
    assert balance(app, 1001) == 5000.0