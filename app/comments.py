from flask import (Blueprint, current_app, flash, g, redirect,
                   render_template, request, url_for)

from .auth import login_required
from .db import get_db

bp = Blueprint("comments", __name__)

MAX_LENGTH = 500


@bp.route("/comments", methods=("GET", "POST"))
@login_required
def comments():
    db = get_db()

    if request.method == "POST":
        body = request.form.get("body", "").strip()
        if not body:
            flash("Comment can't be empty.")
        elif len(body) > MAX_LENGTH:
            flash(f"Comment must be {MAX_LENGTH} characters or fewer.")
        else:
            # The comment is stored exactly as typed in both modes.
            # The flaw is in how it is OUTPUT, not in how it is stored.
            db.execute(
                "INSERT INTO comments (user_id, body) VALUES (?, ?)",
                (g.user["id"], body),
            )
            db.commit()
            return redirect(url_for("comments.comments"))  # avoids resubmit on refresh

    rows = db.execute(
        "SELECT c.id, c.body, c.created_at, u.username "
        "FROM comments c JOIN users u ON u.id = c.user_id "
        "ORDER BY c.id DESC"
    ).fetchall()

    return render_template(
        "comments.html",
        comments=rows,
        vuln_xss=current_app.config["VULN_XSS"],
    )