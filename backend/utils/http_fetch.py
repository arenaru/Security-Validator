"""
One shared GET per target URL per batch.

HSTS, Security Headers, both cookie checks, Response Code and PHP Version all
need the same thing: follow the redirect chain from a URL and look at the
status codes, headers and Set-Cookie lines of every hop, plus the start of the
final body. Each module used to make its own request (with its own TLS
handshake and redirect chain, and most downloaded the whole body). Now the
first module to ask fetches, the others reuse the snapshot, and only the first
PLACEHOLDER_SCAN_BYTES of the body are read.

Outside an engine batch (direct calls, unit tests) there is no memo, so every
call fetches.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

import requests
from requests.structures import CaseInsensitiveDict

from backend.utils.parallel import memoized
from backend.utils.target_resolver import BROWSER_HEADERS, REDIRECT_GUARD

# (connect, read) so a slow connect cannot eat the whole read budget.
FETCH_TIMEOUT = (5, 10)
# Only timeouts are retried: connection and TLS errors are deterministic for a
# host/port, so retrying them just doubles scan time.
FETCH_TIMEOUT_RETRIES = 1
RETRY_BACKOFF_SECONDS = 1.0
# Placeholder pages are small and their markers sit near the top; nothing
# downstream needs more of the body than this.
BODY_HEAD_BYTES = 20_000


@dataclass(frozen=True, slots=True)
class HopSnapshot:
    url: str
    status_code: int
    reason: str
    headers: CaseInsensitiveDict = field(default_factory=CaseInsensitiveDict)
    # Every Set-Cookie line, unmerged: requests' headers mapping folds
    # repeated Set-Cookie headers into one comma-joined string.
    set_cookies: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PageSnapshot:
    """Final response of a redirect chain, shaped like the parts of requests.Response modules use."""

    url: str
    status_code: int
    reason: str
    headers: CaseInsensitiveDict
    set_cookies: tuple[str, ...]
    history: tuple[HopSnapshot, ...]
    text: str

    @property
    def hops(self) -> tuple[HopSnapshot, ...]:
        """Every response in order: redirects first, then the final one."""
        return self.history + (HopSnapshot(self.url, self.status_code, self.reason, self.headers, self.set_cookies),)


def _set_cookie_lines(response) -> tuple[str, ...]:
    try:
        lines = response.raw._original_response.msg.get_all("Set-Cookie")
        if lines:
            return tuple(lines)
    except AttributeError:
        pass
    single = getattr(response, "headers", {}).get("Set-Cookie", "")
    return (single,) if single else ()


def _hop(response) -> HopSnapshot:
    return HopSnapshot(
        url=getattr(response, "url", "") or "",
        status_code=response.status_code,
        reason=getattr(response, "reason", "") or "",
        headers=CaseInsensitiveDict(getattr(response, "headers", {}) or {}),
        set_cookies=_set_cookie_lines(response),
    )


def _body_head(response) -> str:
    """At most BODY_HEAD_BYTES of the body, decoded leniently."""
    raw = getattr(response, "raw", None)
    iter_content = getattr(response, "iter_content", None)
    if raw is None or not callable(iter_content):
        # Stand-ins without a stream (and fully loaded responses) expose text.
        try:
            text = getattr(response, "text", "") or ""
        except Exception:
            return ""
        return text[:BODY_HEAD_BYTES] if isinstance(text, str) else ""

    chunks: list[bytes] = []
    size = 0
    try:
        for chunk in iter_content(chunk_size=4096):
            if not chunk:
                continue
            chunks.append(chunk)
            size += len(chunk)
            if size >= BODY_HEAD_BYTES:
                break
    except requests.exceptions.RequestException:
        # A body cut off mid-read still leaves a usable status and headers.
        pass
    data = b"".join(chunks)[:BODY_HEAD_BYTES]
    encoding = getattr(response, "encoding", None) or "utf-8"
    try:
        return data.decode(encoding, errors="replace")
    except LookupError:
        return data.decode("utf-8", errors="replace")


def _fetch(url: str) -> PageSnapshot:
    last_timeout: Exception | None = None
    for attempt in range(FETCH_TIMEOUT_RETRIES + 1):
        try:
            response = requests.get(
                url,
                hooks=REDIRECT_GUARD,
                headers=BROWSER_HEADERS,
                timeout=FETCH_TIMEOUT,
                verify=False,
                allow_redirects=True,
                stream=True,
            )
            break
        except requests.exceptions.Timeout as exc:
            last_timeout = exc
            if attempt < FETCH_TIMEOUT_RETRIES:
                time.sleep(RETRY_BACKOFF_SECONDS)
    else:
        raise last_timeout  # type: ignore[misc]

    try:
        final = _hop(response)
        return PageSnapshot(
            url=final.url or url,
            status_code=final.status_code,
            reason=final.reason,
            headers=final.headers,
            set_cookies=final.set_cookies,
            history=tuple(_hop(hop) for hop in (getattr(response, "history", None) or [])),
            text=_body_head(response),
        )
    finally:
        close = getattr(response, "close", None)
        if callable(close):
            close()


def fetch_page(url: str) -> PageSnapshot:
    """
    GET ``url`` following redirects (each hop passes the SSRF redirect guard)
    and return a snapshot. Raises the requests exception on failure; within a
    batch, every module asking for the same URL gets the same snapshot or the
    same exception.
    """
    return memoized(("page", url), lambda: _fetch(url))
