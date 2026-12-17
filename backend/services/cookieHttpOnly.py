from backend.services.cookieSecure import _error_row
from backend.utils.cookies import cookie_flags
from backend.utils.http_fetch import fetch_page
from backend.utils.parallel import non_empty, run_parallel
from backend.utils.target_resolver import build_target_candidates


# Cookies that are commonly designed to be readable by browser JS (e.g., CSRF token cookies).
EXCLUDED_COOKIE_NAMES = {
    'xsrf-token',
    'csrf-token',
    '_csrf',
    '__requestverificationtoken',
}

EXCLUDED_COOKIE_KEYWORDS = (
    'xsrf',
    'csrf',
)


def is_cookie_excluded(cookie_name):
    """
    Return True for cookie names intentionally excluded from HttpOnly checks.
    """
    if not cookie_name:
        return False

    name = cookie_name.strip().lower()
    if name in EXCLUDED_COOKIE_NAMES:
        return True

    return any(keyword in name for keyword in EXCLUDED_COOKIE_KEYWORDS)


def check_cookie_httponly(target):
    """
    Check that every cookie set anywhere in the redirect chain carries the
    HttpOnly flag. Returns: dict with url, status, message.
    """
    last_error = None

    for candidate in build_target_candidates(target):
        try:
            page = fetch_page(candidate)
        except Exception as exc:
            last_error = (candidate, exc)
            continue

        flags = cookie_flags(line for hop in page.hops for line in hop.set_cookies)
        if not flags:
            return {"url": candidate, "status": "INFO", "message": "No Cookies Found"}

        excluded = [name for name in flags if is_cookie_excluded(name)]
        missing = [name for name, cookie in flags.items() if name not in excluded and not cookie["httponly"]]
        excluded_note = f" (excluded: {', '.join(excluded)})" if excluded else ""

        if missing:
            return {
                "url": candidate,
                "status": "VULNERABLE",
                "message": f"Cookies without HttpOnly: {', '.join(missing)}{excluded_note}",
            }
        if excluded:
            return {
                "url": candidate,
                "status": "SAFE",
                "message": f"All applicable cookies are HttpOnly{excluded_note}",
            }
        return {"url": candidate, "status": "SAFE", "message": "All Cookies are HttpOnly"}

    if last_error:
        return _error_row(*last_error)
    return {"url": target.strip(), "status": "ERROR", "message": "Unknown Error"}


def run_cookie_httponly_scan(targets_list, max_threads=20):
    """Run the HttpOnly cookie check for every target in parallel, in input order."""
    results = run_parallel(lambda target: check_cookie_httponly(target), non_empty(targets_list), max_threads)
    return [r for r in results if r is not None]
