import math

from flask import (Blueprint, abort, current_app, flash, g,
                   render_template, request)

from .auth import login_required
from .db import get_db

bp = Blueprint("accounts", __name__)


def get_account(account_id):
    """Fetch an account together with its owner's details."""
    account = get_db().execute(
        "SELECT a.id, a.balance, a.user_id, u.username, u.full_name, u.email "
        "FROM accounts a JOIN users u ON u.id = a.user_id "
        "WHERE a.id = ?",
        (account_id,),
    ).fetchone()
    if account is None:
        abort(404)

    if current_app.config["VULN_IDOR"]:
        return account  # VULNERABLE (CWE-639): any logged-in user can read any account

    # FIXED: the backend verifies ownership on every request.
    # 404 instead of 403 so we don't confirm which account IDs exist.
    if account["user_id"] != g.user["id"]:
        abort(404)
    return account


@bp.route("/accounts")
@login_required
def list_accounts():
    accounts = get_db().execute(
        "SELECT id, balance FROM accounts WHERE user_id = ?", (g.user["id"],)
    ).fetchall()
    return render_template("accounts.html", accounts=accounts)


@bp.route("/account/<int:account_id>")
@login_required
def view_account(account_id):
    account = get_account(account_id)
    return render_template("account.html", account=account)


@bp.route("/account/<int:account_id>/transactions")
@login_required
def transactions(account_id):
    account = get_account(account_id)  # same ownership logic as the account page
    rows = get_db().execute(
        "SELECT * FROM transactions "
        "WHERE from_account = ? OR to_account = ? "
        "ORDER BY created_at DESC, id DESC",
        (account_id, account_id),
    ).fetchall()
    return render_template("transactions.html", account=account, transactions=rows)


@bp.route("/transfer", methods=("GET", "POST"))
@login_required
def transfer():
    db = get_db()
    my_accounts = db.execute(
        "SELECT id, balance FROM accounts WHERE user_id = ?", (g.user["id"],)
    ).fetchall()

    if request.method == "POST":
        try:
            from_id = int(request.form["from_account"])
            to_id = int(request.form["to_account"])
            amount = round(float(request.form["amount"]), 2)
        except (KeyError, ValueError):
            flash("Please enter valid account numbers and amount.")
            return render_template("transfer.html", accounts=my_accounts)

        note = request.form.get("note", "")[:200]
        owned = {a["id"]: a["balance"] for a in my_accounts}
        dest = db.execute("SELECT id FROM accounts WHERE id = ?", (to_id,)).fetchone()

        error = None
        if from_id not in owned:
            error = "You can only transfer from your own accounts."
        elif dest is None:
            error = "Destination account not found."
        elif from_id == to_id:
            error = "Choose a different destination account."
        elif not math.isfinite(amount) or amount <= 0:
            error = "Amount must be a positive number."
        elif amount > owned[from_id]:
            error = "Insufficient funds."

        if error:
            flash(error)
        else:
            db.execute("UPDATE accounts SET balance = balance - ? WHERE id = ?",
                       (amount, from_id))
            db.execute("UPDATE accounts SET balance = balance + ? WHERE id = ?",
                       (amount, to_id))
            db.execute(
                "INSERT INTO transactions (from_account, to_account, amount, note) "
                "VALUES (?, ?, ?, ?)",
                (from_id, to_id, amount, note),
            )
            db.commit()
            flash(f"Transferred ${amount:.2f} to account {to_id}.")
            my_accounts = db.execute(
                "SELECT id, balance FROM accounts WHERE user_id = ?", (g.user["id"],)
            ).fetchall()

    return render_template("transfer.html", accounts=my_accounts)