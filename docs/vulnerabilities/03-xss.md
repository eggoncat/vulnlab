# 03. Stored Cross-Site Scripting (XSS)

- **OWASP Top 10 (2021):** A03 Injection
- **CWE:** CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Affected endpoint:** `/comments`
- **Detected by:** Sentinel's stored-markup indicator, pytest, manual testing

## What it is

Stored XSS occurs when user-supplied content is saved and later rendered as
executable browser content. Reflected XSS is returned immediately from a
request; stored XSS persists and runs for each user who views the content, so
the victim does not need to open a crafted link.

## Vulnerable code

The comments template deliberately disables Jinja's automatic escaping:

```html
<p>{{ c['body']|safe }}</p>
```

The vulnerable branch is in
[`app/templates/comments.html`](../../app/templates/comments.html).

## How I tested it

Sentinel posts a harmless marker such as
`<b data-sentinel="...">sentinel-test</b>`, then requests `/comments` and
checks whether the stored marker is returned as live HTML. It does not submit
or execute a script. In vulnerable mode, the marker is unescaped; with the fix
enabled, the HTML is escaped and the scanner no longer reports stored XSS.
Pytest also checks the vulnerable and secure rendering behavior.

## Risk

Script running in another user's browser has that user's access to the site.
It can change what the page shows, make same-origin requests on the user's
behalf (for example, attempt a transfer), or read data visible on the page.
This lab has no CSRF protection, which is a separate limitation that can
compound the impact.

## The fix

Remove `|safe` and let Jinja escape the stored value:

```html
<p>{{ c['body'] }}</p>
```

## Why the fix works

For HTML templates, Jinja escapes output by default. The browser receives
characters such as `&lt;script&gt;` and displays them as text rather than
interpreting them as a script. The flaw was introduced by deliberately
turning that protection off.

Encoding must match the output context: HTML body text, attributes, JavaScript,
and URLs require different handling. If rich text HTML is a product
requirement, use a maintained sanitizer such as `nh3`; hand-written
blocklists are easy to bypass.

## Defence in depth

In secure mode, the app sends a Content Security Policy (CSP) that disallows
inline scripts and scripts from other origins. This gives the browser a
second-layer restriction if an encoding bug is missed; it does not make
unescaped output safe or replace output encoding.

## Limitations

The scanner tests stored markup with a harmless HTML tag, not JavaScript
execution, and does not cover every reflected or DOM-based XSS context. The
lab does not yet implement CSRF protection; preventing XSS is still necessary,
since CSRF controls do not replace output encoding.