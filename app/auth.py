import functools
import bcrypt
from flask import (Blueprint, current_app, flash, g, redirect,
                   render_template, request, session, url_for)
from .db import get_db

bp = Blueprint("auth", __name__)


def hash_password(password):
    if current_app.config["VULN_WEAK_PW"]:
        return password  # VULNERABLE (CWE-256): plaintext storage
    # FIXED: bcrypt generates a unique salt per password and is deliberately slow
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(stored, password):
    if current_app.config["VULN_WEAK_PW"]:
        return stored == password  # VULNERABLE
    try:
        return bcrypt.checkpw(password.encode(), stored.encode())
    except ValueError:
        return False  # stored value isn't a bcrypt hash (DB seeded in the other mode)


@bp.before_app_request
def load_user():
    user_id = session.get("user_id")
    g.user = None
    if user_id is not None:
        g.user = get_db().execute(
            "SELECT * FROM users WHERE id = ?", (user_id,)
        ).fetchone()


def login_required(view):
    @functools.wraps(view)
    def wrapped(**kwargs):
        if g.user is None:
            return redirect(url_for("auth.login"))
        return view(**kwargs)
    return wrapped


@bp.route("/")
def index():
    return render_template("index.html")


@bp.route("/register", methods=("GET", "POST"))
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip()

        if not username or not password:
            flash("Username and password are required.")
        else:
            db = get_db()
            try:
                cur = db.execute(
                    "INSERT INTO users (username, password, full_name, email) "
                    "VALUES (?, ?, ?, ?)",
                    (username, hash_password(password), full_name, email),
                )
                next_id = db.execute(
                    "SELECT COALESCE(MAX(id), 1000) + 1 FROM accounts"
                ).fetchone()[0]
                db.execute(
                    "INSERT INTO accounts (id, user_id, balance) VALUES (?, ?, ?)",
                    (next_id, cur.lastrowid, 100.0),  # starter fake money
                )
                db.commit()
                flash("Registered. Please log in.")
                return redirect(url_for("auth.login"))
            except db.IntegrityError:
                flash("That username is taken.")
    return render_template("register.html")


@bp.route("/login", methods=("GET", "POST"))
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        user = get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

        if user is None or not verify_password(user["password"], password):
            flash("Invalid username or password.")  # same message for both cases
        else:
            session.clear()
            session["user_id"] = user["id"]
            return redirect(url_for("auth.index"))
    return render_template("login.html")


@bp.route("/logout", methods=("POST",))
def logout():
    session.clear()
    return redirect(url_for("auth.index"))