import requests

from backend.utils.cookies import cookie_flags
from backend.utils.http_fetch import fetch_page
from backend.utils.parallel import non_empty, run_parallel
from backend.utils.target_resolver import build_target_candidates


def _error_row(candidate, exc):
    if isinstance(exc, requests.exceptions.Timeout):
        message = "Connection Timeout"
    elif isinstance(exc, requests.exceptions.ConnectionError):
        message = "Connection Refused"
    else:
        message = f"Error: {str(exc)[:50]}"
    return {"url": candidate, "status": "ERROR", "message": message}


def check_cookie_security(target):
    """
    Check that every cookie set anywhere in the redirect chain carries the
    Secure flag. Returns: dict with url, status, message.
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

        insecure = [name for name, cookie in flags.items() if not cookie["secure"]]
        if insecure:
            return {"url": candidate, "status": "VULNERABLE", "message": f"Insecure Cookies: {', '.join(insecure)}"}
        return {"url": candidate, "status": "SAFE", "message": "All Cookies are Secure"}

    if last_error:
        return _error_row(*last_error)
    return {"url": target.strip(), "status": "ERROR", "message": "Unknown Error"}


def run_cookie_scan(targets_list, max_threads=20):
    """Run the cookie Secure-flag check for every target in parallel, in input order."""
    results = run_parallel(lambda target: check_cookie_security(target), non_empty(targets_list), max_threads)
    return [r for r in results if r is not None]
