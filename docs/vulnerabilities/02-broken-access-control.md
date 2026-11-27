# 02. Broken Access Control (IDOR)

- **OWASP Top 10 (2021):** A01 Broken Access Control
- **CWE:** CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Affected endpoints:** `/account/<account_id>`, `/account/<account_id>/transactions`
- **Detected by:** Two-user pytest cases and manual testing; not detected by Sentinel's black-box checks

## What it is

An insecure direct object reference (IDOR) happens when an application uses an
identifier supplied by the user to select an object but fails to check whether
that user is allowed to access it. The account ID is not a permission: the
server must enforce ownership on each request.

## Vulnerable code

The account is looked up by ID. In vulnerable mode, the helper returns it
without comparing its owner to the logged-in user:

```python
account = get_db().execute(
    "SELECT a.id, a.balance, a.user_id, u.username, u.full_name, u.email "
    "FROM accounts a JOIN users u ON u.id = a.user_id "
    "WHERE a.id = ?",
    (account_id,),
).fetchone()

if current_app.config["VULN_IDOR"]:
    return account  # No ownership check
```

The route and shared lookup are in
[`app/accounts.py`](../../app/accounts.py).

## How I tested it

I logged in as Alice and requested Bob's seeded account by changing the URL
from `/account/1001` to `/account/1002`. Vulnerable mode returned the other
account; secure mode returned `404`. The transactions route uses the same
lookup, so it receives the same ownership check. Pytest exercises the behavior
with separate users.

## Risk

Any logged-in user who can obtain another account ID can read that user's
personal and financial data, including account details and transactions. This
can expose private records even when the attacker has a valid account of their
own.

## The fix

Compare the account owner with the authenticated user's ID on every request:

```python
if account["user_id"] != g.user["id"]:
    abort(404)
```

The shared helper applies this check to both account and transactions pages.

## Why the fix works

The server uses the session identity as the authorization source and denies a
request when the selected account belongs to someone else. Returning `404`
instead of `403` makes an unauthorized account look like a nonexistent one,
so the response does not confirm whether that ID is valid.

## Defence in depth

Random, unguessable identifiers such as UUIDs can make enumeration harder, but
they do not fix the authorization flaw. IDs can be observed, leaked, or
otherwise obtained. Server-side ownership checks are the real fix; opaque IDs
are only an optional extra layer.

## Limitations

Sentinel does not try to infer account ownership from black-box responses, so
this issue is covered by two-user tests and manual verification instead. The
lab demonstrates account ownership checks, not a full role or permission
system.