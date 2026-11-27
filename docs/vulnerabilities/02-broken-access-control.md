# Broken Access Control: Insecure Direct Object Reference

## What it is

An insecure direct object reference (IDOR) occurs when an application uses a
user-controlled identifier to find a resource but does not check whether the
current user is allowed to access it. In this lab, a logged-in user can request
an account by its numeric ID.

## Vulnerable code

The vulnerable path returns the account found by ID without checking that the
account belongs to the logged-in user:

```python
account = get_db().execute(
    "SELECT id, balance, user_id FROM accounts WHERE id = ?",
    (account_id,),
).fetchone()
return account  # No ownership check
```

In the lab, this behavior is enabled by `VULN_IDOR` in
[`app/accounts.py`](../../app/accounts.py).

## Risk

Any logged-in user can change the ID in the URL, such as `/account/1001`, to
read another user's personal and financial data. The same authorization
failure can expose associated account information through other endpoints.

## Fix

On every request for an account, the backend must compare its `user_id` with
the authenticated user's ID from the session and deny access when they differ:

```python
if account["user_id"] != g.user["id"]:
    abort(404)
```

The lab applies this check in the shared account lookup used by both the
account and transactions routes. Returning `404` also avoids confirming
whether another user's account ID exists.

Using random, unguessable identifiers such as UUIDs instead of sequential IDs
like `1001` and `1002` can make enumeration harder, but it does not fix missing
authorization. IDs can be observed or obtained in other ways. Enforce
ownership checks on every request; unpredictable IDs are only an optional
additional layer.

## Classification

- **OWASP Top 10:** A01:2021 — Broken Access Control
- **CWE-639:** Authorization Bypass Through User-Controlled Key