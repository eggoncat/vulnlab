from .db import get_db
from .auth import hash_password

# id, username, password, full name, email, account id, balance
USERS = [
    (1, "alice", "password123", "Alice Tan", "alice@example.test", 1001, 5000.0),
    (2, "bob",   "hunter2",     "Bob Lim",   "bob@example.test",   1002, 3000.0),
    (3, "carol", "letmein",     "Carol Ng",  "carol@example.test", 1003, 800.0),
]

TRANSACTIONS = [
    (1001, 1002, 150.0, "Lunch"),
    (1002, 1003, 40.0,  "Movie tickets"),
    (1003, 1001, 25.0,  "Book"),
]


def seed():
    db = get_db()
    for uid, username, pw, name, email, acct, balance in USERS:
        db.execute(
            "INSERT INTO users (id, username, password, full_name, email) "
            "VALUES (?, ?, ?, ?, ?)",
            (uid, username, hash_password(pw), name, email),
        )
        db.execute(
            "INSERT INTO accounts (id, user_id, balance) VALUES (?, ?, ?)",
            (acct, uid, balance),
        )
    for frm, to, amount, note in TRANSACTIONS:
        db.execute(
            "INSERT INTO transactions (from_account, to_account, amount, note) "
            "VALUES (?, ?, ?, ?)",
            (frm, to, amount, note),
        )
    db.commit()