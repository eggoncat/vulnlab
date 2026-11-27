from urllib.parse import urlparse

import requests

ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1"}


class ScopeError(Exception):
    """Raised when a target or request is outside the allowed local lab scope."""


def validate_target(url: str) -> str:
    """Return the normalised base URL, or raise ScopeError if it isn't a local lab address."""
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
    except ValueError:
        raise ScopeError(f"Malformed URL: {url!r}")

    if parsed.scheme not in ("http", "https"):
        raise ScopeError("Only http:// and https:// targets are supported.")
    if host not in ALLOWED_HOSTS:
        raise ScopeError(
            f"'{host or url}' is not allowed. Sentinel only scans the local lab "
            f"({', '.join(sorted(ALLOWED_HOSTS))})."
        )
    return f"{parsed.scheme}://{parsed.netloc}"


class ScopedSession(requests.Session):
    """A requests session that re-validates every URL and never follows redirects."""

    def __init__(self, timeout: int = 5):
        super().__init__()
        self.timeout = timeout
        self.trust_env = False  # ignore proxy environment variables
        self.headers["User-Agent"] = "sentinel-scan/1.0 (local lab scanner)"

    def request(self, method, url, **kwargs):
        validate_target(url)
        kwargs.setdefault("timeout", self.timeout)
        kwargs["allow_redirects"] = False  # a redirect could point outside the lab
        return super().request(method, url, **kwargs)