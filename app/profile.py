from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from .auth import login_required
from .db import get_db

bp = Blueprint("profile", __name__)


@bp.route("/profile", methods=("GET", "POST"))
@login_required
def profile():
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()[:100]
        email = request.form.get("email", "").strip()[:120]

        if email and "@" not in email:
            flash("Please enter a valid email address.")
        else:
            # The user ID comes from the session, never from the form or URL,
            # so a user can only ever update their own profile.
            db = get_db()
            db.execute(
                "UPDATE users SET full_name = ?, email = ? WHERE id = ?",
                (full_name, email, g.user["id"]),
            )
            db.commit()
            flash("Profile updated.")
            return redirect(url_for("profile.profile"))

    return render_template("profile.html")