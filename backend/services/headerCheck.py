import requests

from backend.utils.http_fetch import fetch_page
from backend.utils.parallel import non_empty, run_parallel
from backend.utils.target_resolver import build_target_candidates

# Header yang wajib dicek
SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS (Enforce HTTPS)",
    "X-Frame-Options": "Anti-Clickjacking",
    "X-Content-Type-Options": "Anti-MIME Sniffing",
    "Content-Security-Policy": "Anti-XSS (CSP)",
    "Referrer-Policy": "Privacy Referrer",
    "Permissions-Policy": "Browser Features Control"
}


def evaluate_headers(url, page) -> dict:
    """
    Score the security headers of the final response.

    Headers are judged on whatever the target answered. A 401 API root or a
    404 page is a fact about the host (Response Code Check reports it); it is
    not a reason to skip the header check or to flag the target.
    """
    missing = []
    found = 0
    for header in SECURITY_HEADERS:
        value = page.headers.get(header)
        if value is None:
            missing.append(header)
        elif not value.strip():
            missing.append(f"{header} (Empty Value)")
        else:
            found += 1

    return {
        "URL": url,
        "Status Code": page.status_code,
        "Redirects": len(page.history),
        "Missing Headers": ", ".join(missing) if missing else "None (All Found)",
        "Score": f"{found}/{len(SECURITY_HEADERS)}",
        "Status": "VULNERABLE" if missing else "SECURE",
        "Error": None,
    }


def _check_single_target(url: str) -> dict:
    candidates = build_target_candidates(url.strip())
    last_error = None

    for candidate in candidates:
        try:
            return evaluate_headers(candidate, fetch_page(candidate))
        except requests.exceptions.Timeout:
            last_error = ("TIMEOUT", "Connection timeout", candidate)
        except requests.exceptions.ConnectionError as e:
            last_error = ("CONNECTION_ERROR", str(e)[:100], candidate)
        except requests.exceptions.RequestException as e:
            last_error = ("REQUEST_ERROR", str(e)[:100], candidate)
        except Exception as e:
            last_error = ("ERROR", f"Unexpected: {str(e)[:100]}", candidate)

    status, error, failed_url = last_error or ("ERROR", "Unknown request error", candidates[0] if candidates else url)
    return {
        "URL": failed_url,
        "Status Code": "N/A",
        "Redirects": 0,
        "Missing Headers": "-",
        "Score": f"0/{len(SECURITY_HEADERS)}",
        "Status": status,
        "Error": error,
    }


def check_security_headers(targets, max_threads=20):
    results = run_parallel(lambda target: _check_single_target(target), non_empty(targets), max_threads)
    return [r for r in results if r is not None]
