# Cross-Site Scripting (Stored XSS)

## What it is

Cross-site scripting (XSS) occurs when untrusted content is rendered as
executable browser content instead of being displayed as text. In stored XSS,
the content is saved by the application and runs in the browser of each user
who later views it. Unlike reflected XSS, it does not require the victim to
open a crafted link.

## Vulnerable code

The comments page deliberately uses Jinja's `safe` filter on stored user
input:

```html
<p>{{ c['body']|safe }}</p>
```

The filter disables Jinja's normal escaping, so the browser interprets the
comment as HTML. This is the vulnerable branch in
[`app/templates/comments.html`](../../app/templates/comments.html).

## Risk

Script running in another user's browser runs with that user's access to the
site. It can change what the page displays, make requests on the user's behalf
(for example, attempt a transfer), or read data visible on the page.

## Fix

Use output encoding and leave Jinja's automatic escaping enabled:

```html
<p>{{ c['body'] }}</p>
```

The browser receives encoded text such as `&lt;script&gt;` and displays it
instead of interpreting it as a script. Jinja does this by default for HTML
templates; the vulnerability was introduced by deliberately disabling that
behavior with `|safe`.

Encoding must match the output context. HTML body text, HTML attributes,
JavaScript, and URLs each have different encoding requirements. If the
application must accept some HTML, use a maintained HTML sanitizer such as
`nh3`; do not rely on hand-written blocklists, which are easy to bypass.

## Defence in depth

In secure mode, the lab also sends a Content Security Policy (CSP) that blocks
inline scripts and scripts from other origins. This can make a missed
encoding bug harder to exploit, but CSP is a second layer—not a replacement
for correct output encoding.

## Known limitations

The lab does not yet include CSRF protection. This is a separate weakness that
can compound the impact of browser-based attacks. XSS prevention remains
necessary; CSRF protections do not replace output encoding.

## Classification

- **OWASP Top 10:** A03:2021 — Injection
- **CWE-79:** Improper Neutralization of Input During Web Page Generation