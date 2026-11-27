# Weak Password Storage

## What it is

Password storage is weak when an application stores passwords in plaintext or
uses a fast, unsalted hash. Passwords should be stored using a password-hashing
algorithm designed to resist guessing attacks.

## Vulnerable code

When `VULN_WEAK_PW` is enabled, the lab stores the submitted password as-is and
compares it directly during login:

```python
if current_app.config["VULN_WEAK_PW"]:
    return password

if current_app.config["VULN_WEAK_PW"]:
    return stored == password
```

This behavior is implemented in [`app/auth.py`](../../app/auth.py).

## Risk

A database leak exposes every user's password in readable form. Attackers can
then try those credentials on other services, where users may have reused the
same password. Even when passwords are hashed, a fast or unsalted hash makes
offline guessing easier.

## Fix

Use bcrypt to hash passwords before storing them, and verify login attempts
with bcrypt rather than comparing plaintext. Bcrypt generates a unique random
salt for each password hash:

```python
stored = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
valid = bcrypt.checkpw(password.encode(), stored.encode())
```

Never store plaintext passwords or try to decrypt password hashes. In this
lab, the secure implementation is used when `VULN_WEAK_PW` is disabled, such
as by setting `SECURE_MODE=1`.

## Classification

- **OWASP Top 10:** A02:2021 — Cryptographic Failures
- **CWE-256:** Plaintext Storage of a Password
- **CWE-916:** Use of Password Hash With Insufficient Computational Effort