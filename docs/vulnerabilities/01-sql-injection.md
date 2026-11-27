# 01. SQL Injection

- **OWASP Top 10 (2021):** A03 Injection
- **CWE:** CWE-89 (SQL Injection), CWE-209 (Sensitive Information in Error Message)
- **Affected endpoint:** `/search?user=`
- **Detected by:** Sentinel scanner (error and boolean indicators), manual testing

## What it is

SQL injection occurs when user input is joined into an SQL statement in a way
that lets the input change the query's meaning. The database then interprets
part of the user's value as SQL syntax rather than as search data.

## Vulnerable code

The vulnerable branch concatenates the search term into the `LIKE` expression
and returns the raw SQLite error to the page:

```python
sql = (
    "SELECT id, username, full_name FROM users "
    "WHERE username LIKE '%" + term + "%'"
)
results = db.execute(sql).fetchall()
```

This branch is in [`app/search.py`](../../app/search.py).

## How I tested it

I first searched for a random value such as `zz<random>` to establish a
no-results baseline. In vulnerable mode, a single quote (`'`) produced a
verbose database error, and `' OR 1=1--` changed the condition and returned
all three seeded users instead of no matches. With the parameterised branch
enabled, the same strings are treated as search text and Sentinel no longer
reports the SQL injection indicators.

The before/after screenshots show the scanner results; the full sample reports
are in [`docs/sample-reports/`](../sample-reports/).

![Before-fix scan report](../screenshots/before-fix.png)

![After-fix scan report](../screenshots/after-fix.png)

## Risk

An attacker may read data the page was not meant to expose. Depending on the
database and query, SQL injection can also enable data modification or
authentication bypass; verbose database errors reveal details that make
attacks easier. This lab's search query selects profile fields, not passwords,
but a separate database disclosure combined with plaintext password storage
would expose immediately usable credentials, which users may have reused on
other services.

## The fix

Bind the search term as a parameter instead of inserting it into the SQL text:

```python
results = db.execute(
    "SELECT id, username, full_name FROM users WHERE username LIKE ?",
    (f"%{term}%",),
).fetchall()
```

## Why the fix works

The SQL statement and the input value travel separately. SQLite parses the
fixed query structure first, then binds `term` as data, so SQL-looking input
cannot add operators or change the query.

## Defence in depth

Return a generic search error to users and log details only on the server.
Give the database account only the permissions it needs. Input validation can
also improve usability, but filtering or blocklists are not substitutes for
parameterised queries.

## Limitations

This demonstration uses a SQLite `SELECT` search and proves data exposure and
error disclosure, not every effect SQL injection can have on other database
engines or queries. The scanner uses known indicators and does not prove that
all injection paths are absent.