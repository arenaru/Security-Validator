import re

import requests

from backend.utils.http_fetch import fetch_page
from backend.utils.parallel import non_empty, run_parallel
from backend.utils.target_resolver import build_target_candidates

VULN_NAME_HSTS = "HTTP Strict Transport Security (HSTS) Policy Not Enabled"
_MAX_AGE_RE = re.compile(r"max-age\s*=\s*\"?(\d+)\"?", re.IGNORECASE)


def _row(url, status, detail, vuln_name=None):
    return {"URL": url, "Status": status, "Detail": detail, "vuln_name": vuln_name}


def evaluate_hsts(url, page):
    """
    Judge the Strict-Transport-Security header of the final response.

    The status code is context, not a verdict: an API root answering 401 or a
    site answering 404 still either sends HSTS or does not, and a missing
    header is the finding either way.
    """
    code_note = f"(HTTP {page.status_code})"
    if (page.url or url).lower().startswith("http://"):
        # Browsers ignore HSTS received over plain HTTP, so even a header here protects nothing.
        return _row(url, "INSECURE", f"{VULN_NAME_HSTS}: final page served over plain HTTP {code_note}", VULN_NAME_HSTS)
    header = page.headers.get("Strict-Transport-Security")
    if not header:
        return _row(url, "INSECURE", f"{VULN_NAME_HSTS} {code_note}", VULN_NAME_HSTS)

    match = _MAX_AGE_RE.search(header)
    if match is None:
        return _row(url, "INSECURE", f"HSTS header without a valid max-age: {header} {code_note}", VULN_NAME_HSTS)
    if int(match.group(1)) == 0:
        # max-age=0 tells browsers to forget the policy: HSTS deliberately off.
        return _row(url, "INSECURE", f"HSTS disabled (max-age=0) {code_note}", VULN_NAME_HSTS)
    return _row(url, "SECURE", header)


def check_hsts(target):
    last_error = None
    for candidate in build_target_candidates(target):
        try:
            return evaluate_hsts(candidate, fetch_page(candidate))
        except requests.exceptions.Timeout:
            last_error = _row(candidate, "ERROR", "Connection Timeout")
        except requests.exceptions.ConnectionError:
            last_error = _row(candidate, "ERROR", "Connection Refused / Down")
        except Exception as exc:
            last_error = _row(candidate, "ERROR", str(exc)[:200])
    return last_error or _row(target.strip(), "ERROR", "Unknown Error")


def run_hsts_scan(targets, max_threads=20):
    """HSTS check for every target in parallel. Returns rows in input order."""
    results = run_parallel(lambda target: check_hsts(target), non_empty(targets), max_threads)
    return [r for r in results if r is not None]
