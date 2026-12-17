"""Set-Cookie parsing shared by the Secure and HttpOnly checks."""
from __future__ import annotations

from typing import Iterable


def parse_set_cookie(line: str) -> tuple[str, frozenset[str]] | None:
    """Return (cookie name, lowercase attribute names) for one Set-Cookie line."""
    parts = (line or "").split(";")
    name_value = parts[0].strip()
    if "=" not in name_value:
        return None
    name = name_value.split("=", 1)[0].strip()
    if not name:
        return None
    attributes = frozenset(part.split("=", 1)[0].strip().lower() for part in parts[1:] if part.strip())
    return name, attributes


def cookie_flags(lines: Iterable[str]) -> dict[str, dict[str, bool]]:
    """
    Flags per cookie name across every Set-Cookie line of a redirect chain.

    A flag counts only if EVERY line setting that cookie carries it. A cookie
    set once without Secure (say on the http:// hop) and again with it is still
    exposed by the first response, so it must not pass. The two checks used to
    disagree here: HttpOnly passed if any line had the flag, Secure took
    whichever line came last.
    """
    flags: dict[str, dict[str, bool]] = {}
    for line in lines:
        parsed = parse_set_cookie(line)
        if parsed is None:
            continue
        name, attributes = parsed
        current = flags.setdefault(name, {"secure": True, "httponly": True})
        current["secure"] = current["secure"] and "secure" in attributes
        current["httponly"] = current["httponly"] and "httponly" in attributes
    return flags
