# SQL Injection

## What it is

SQL injection happens when untrusted input is combined with SQL in a way that
lets the input alter the query's structure, rather than being handled only as
data.

## Vulnerable code

The vulnerable search path concatenates the user-provided search term into the
SQL statement:

```python
sql = (
    "SELECT id, username, full_name FROM users "
    "WHERE username LIKE '%" + term + "%'"
)
results = db.execute(sql).fetchall()
```

Because `term` becomes part of the SQL text, crafted input can change what the
database executes. The vulnerable implementation is in
[`app/search.py`](../../app/search.py).

## Risk

An attacker may read data the page was never meant to expose. Depending on the
database and the query, SQL injection can also allow data modification or
authentication bypass. Verbose database errors can reveal query and schema
details, making further attacks easier.

## Fix

Use a parameterised query. The SQL text and the user input are sent separately,
so the database treats the input as a value rather than parsing it as SQL:

```python
results = db.execute(
    "SELECT id, username, full_name FROM users WHERE username LIKE ?",
    (f"%{term}%",),
).fetchall()
```

Parameterisation is the actual SQL injection fix. Input validation, a
least-privilege database account, generic error messages, and an ORM used
safely can provide additional defence in depth. Input filtering or blocklists
alone are not reliable substitutes for parameterised queries.

## Classification

- **OWASP Top 10:** A03:2021 — Injection
- **CWE-89:** Improper Neutralization of Special Elements used in an SQL Command
- **CWE-209:** Generation of Error Message Containing Sensitive Information