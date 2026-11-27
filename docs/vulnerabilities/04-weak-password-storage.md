# 04. Weak Password Storage

- **OWASP Top 10 (2021):** A02 Cryptographic Failures
- **CWE:** CWE-256 (Plaintext Storage of a Password), CWE-916 (Insufficient Computational Effort)
- **Affected features:** Registration, login, and the `users.password` database field
- **Detected by:** Pytest, code review, and local database inspection; not detected by Sentinel's black-box checks

## What it is

Weak password storage means saving passwords in a form that can be read or
recovered too easily if the database is exposed. Passwords should be stored
with a purpose-built, slow, salted password-hashing algorithm, not as
plaintext or as a fast general-purpose digest.

## Vulnerable code

When `VULN_WEAK_PW` is enabled, the app stores the password as-is and compares
it directly during login:

```python
if current_app.config["VULN_WEAK_PW"]:
    return password

if current_app.config["VULN_WEAK_PW"]:
    return stored == password
```

This behavior is in [`app/auth.py`](../../app/auth.py).

## How I tested it

I registered or seeded a test account in vulnerable mode and inspected the
local `users.password` value: it was the original password. In secure mode,
the stored value is a bcrypt hash and login verifies it with `bcrypt.checkpw`.
The password-storage tests cover both modes; this is not something the
black-box scanner can reliably infer from HTTP responses alone.

## Risk

A database leak containing plaintext passwords is immediately useful: an
attacker can try each password on this and other services. Reuse makes that
especially damaging. A fast unsalted hash such as plain SHA-256 is not a safe
alternative: it allows rapid offline guesses, and identical passwords produce
identical hashes.

## The fix

Hash each password with bcrypt before storing it, then use bcrypt's verification
function at login:

```python
stored = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
valid = bcrypt.checkpw(password.encode(), stored.encode())
```

## Why the fix works

Bcrypt generates a random salt for each password and stores the salt and cost
parameters with the resulting hash. Unique salts prevent equal passwords from
having identical stored hashes; bcrypt's configurable computational cost
makes each offline guess slower than with a fast digest. Password hashes are
one-way: the app verifies a candidate rather than decrypting the stored value.

## Defence in depth

Encourage unique passwords and consider multi-factor authentication. Rate
limiting and monitoring can slow online guessing, but they do not protect a
stolen database. Bcrypt does not make weak or reused passwords strong.

## Limitations

The lab demonstrates plaintext storage versus bcrypt, not password strength
screening, credential reuse detection, or online login throttling. Its
black-box scanner cannot determine whether a server hashes passwords safely;
that requires code review or inspection of controlled test data.