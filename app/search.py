import sqlite3

from flask import Blueprint, current_app, render_template, request

from .auth import login_required
from .db import get_db

bp = Blueprint("search", __name__)


@bp.route("/search")
@login_required
def search():
    term = request.args.get("user", "").strip()
    results, error = [], None

    if term:
        db = get_db()
        try:
            if current_app.config["VULN_SQLI"]:
                # VULNERABLE (CWE-89): user input is concatenated into the SQL string,
                # so the input can change the structure of the query.
                sql = (
                    "SELECT id, username, full_name FROM users "
                    "WHERE username LIKE '%" + term + "%'"
                )
                results = db.execute(sql).fetchall()
            else:
                # FIXED: the query structure is fixed; the input is sent separately
                # as a bound parameter and is only ever treated as data.
                results = db.execute(
                    "SELECT id, username, full_name FROM users "
                    "WHERE username LIKE ?",
                    (f"%{term}%",),
                ).fetchall()
        except sqlite3.Error as e:
            if current_app.config["VULN_SQLI"]:
                error = f"Database error: {e}"  # VULNERABLE (CWE-209): leaks internals
            else:
                current_app.logger.exception("Search failed")  # log it, don't show it
                error = "Something went wrong with your search."

    return render_template("search.html", term=term, results=results, error=error)