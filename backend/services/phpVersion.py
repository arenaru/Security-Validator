import re

import requests

from backend.utils.http_fetch import fetch_page
from backend.utils.parallel import non_empty, run_parallel
from backend.utils.target_resolver import build_target_candidates

# Regex untuk menangkap versi PHP (misal: 7.4.3, 8.0, 5.6)
PHP_VERSION_REGEX = re.compile(r'PHP\/([0-9]+\.[0-9]+(\.[0-9]+)?)', re.IGNORECASE)


def find_php_versions(page) -> list[str]:
    """PHP versions disclosed in X-Powered-By or Server on any hop of the redirect chain."""
    found = []
    for hop in page.hops:
        for header_name in ('X-Powered-By', 'Server'):
            value = hop.headers.get(header_name, '') or ''
            match = PHP_VERSION_REGEX.search(value)
            if match:
                entry = f"PHP {match.group(1)} (in {header_name})"
            elif "php" in value.lower() and any(c.isdigit() for c in value):
                entry = f"{value.strip()} (in {header_name})"
            else:
                continue
            if entry not in found:
                found.append(entry)
    return found


def check_php_version(target):
    candidates = build_target_candidates(target)
    result = {
        "URL": candidates[0] if candidates else target.strip(),
        "status": "SECURE",
        "details": "No PHP version detected",
        "vuln_name": None,
    }
    last_error = None

    for url in candidates:
        try:
            page = fetch_page(url)
        except requests.exceptions.Timeout:
            last_error = (url, "Connection Timeout")
            continue
        except Exception as e:
            last_error = (url, str(e)[:200])
            continue

        result["URL"] = url
        versions = find_php_versions(page)
        if versions:
            result["status"] = "DISCLOSURE"
            result["details"] = ", ".join(versions)
            result["vuln_name"] = "Version Disclosure (PHP)"
        return result

    if last_error:
        result.update({"URL": last_error[0], "status": "ERROR", "details": last_error[1], "vuln_name": None})
    return result


def _safe_check(target):
    # A crash on one target must not drop its row: every target stays visible.
    try:
        return check_php_version(target)
    except Exception as exc:
        return {"URL": target, "status": "ERROR", "details": f"Error: {str(exc)[:150]}", "vuln_name": None}


def run_php_scan(targets_list, max_threads=20):
    """PHP version disclosure check for every target in parallel, in input order."""
    results = run_parallel(_safe_check, non_empty(targets_list), max_threads)
    return [r for r in results if r is not None]
