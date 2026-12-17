import concurrent.futures
import re
import time

import requests
import urllib3

from backend.utils.target_resolver import build_target_candidates, REDIRECT_GUARD

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# (connect, read) so a slow connect cannot eat the whole read budget.
TIMEOUT = (5, 10)
TIMEOUT_RETRIES = 1
RETRY_BACKOFF_SECONDS = 1.0
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0.0.0 Safari/537.36"

# Browser-like headers. A bare User-Agent is enough of an outlier that some WAFs
# answer 403 to it, which would be reported as the target's real response code.
HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}


# Only the head of the body is inspected: placeholder pages are small and their
# markers sit near the top, so scanning megabytes of a real site buys nothing.
PLACEHOLDER_SCAN_BYTES = 20_000

# Visible-text length under which a page counts as "thin". Weak signatures such
# as "coming soon" only count on thin pages or in the <title>, so a real article
# that mentions "coming soon" mid-text is not flagged.
THIN_PAGE_CHARS = 2_000

# (label, strong patterns, weak patterns). A strong pattern anywhere in the body
# is enough on its own. A weak pattern needs the <title> or a thin page.
# Order matters: the first matching label wins, so the more specific categories
# (suspended, cPanel) come before the generic ones.
PLACEHOLDER_SIGNATURES = (
    (
        "account suspended",
        (
            r"cgi-sys/suspendedpage",
            r"this account has been suspended",
        ),
        (
            r"account\s+(?:has\s+been\s+)?suspended",
            r"website\s+(?:has\s+been\s+)?suspended",
        ),
    ),
    (
        "cPanel default page",
        (
            r"<title>\s*default web site page\s*</title>",
            r"/img-sys/powered_by_cpanel",
            r"/img-sys/server_misconfigured",
            r"cgi-sys/defaultwebpage",
        ),
        (),
    ),
    (
        "parked / for-sale domain",
        (
            r"this domain (?:is|may be) for sale",
            r"buy this domain",
            r"this domain is parked",
            r"sedoparking\.com",
            r"parkingcrew\.net",
            r"bodis\.com",
            r"afternic\.com",
            r"\bdan\.com/buy-domain",
        ),
        (r"domain (?:is|may be) for sale", r"parked domain", r"domain\s+parking"),
    ),
    (
        "default web server page",
        (
            r"<title>\s*welcome to nginx!?\s*</title>",
            r"apache2 (?:ubuntu|debian) default page",
            r"<h1>\s*it works!\s*</h1>",
            r"<title>\s*iis windows server\s*</title>",
            r"test page for the (?:apache|nginx)",
            r"<title>\s*apache http server test page",
        ),
        (),
    ),
    (
        "under construction / coming soon",
        (),
        (r"under\s+construction", r"coming\s+soon", r"website\s+is\s+being\s+built"),
    ),
)

_COMPILED_SIGNATURES = tuple(
    (
        label,
        tuple(re.compile(p, re.IGNORECASE) for p in strong),
        tuple(re.compile(p, re.IGNORECASE) for p in weak),
    )
    for label, strong, weak in PLACEHOLDER_SIGNATURES
)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_STRIP_BLOCKS_RE = re.compile(r"<(script|style)[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")


def _detect_placeholder(response):
    """
    Return a label when a 2xx response is a placeholder rather than a real
    site (cPanel default page, parked domain, suspended account, stock web
    server page, "coming soon"), else None.

    Hosting providers answer 200 for these, so the code alone says "alive"
    while nothing is actually hosted there. This is a note for the reader, not
    a finding: it never sets a status or severity.
    """
    status = getattr(response, "status_code", None)
    if not isinstance(status, int) or not 200 <= status < 300:
        return None

    try:
        body = getattr(response, "text", "") or ""
    except Exception:
        # Undecodable body: nothing to classify.
        return None
    if not isinstance(body, str) or not body:
        return None
    body = body[:PLACEHOLDER_SCAN_BYTES]

    title_match = _TITLE_RE.search(body)
    title = title_match.group(1) if title_match else ""
    visible = _WS_RE.sub(" ", _TAG_RE.sub(" ", _STRIP_BLOCKS_RE.sub(" ", body))).strip()
    is_thin = len(visible) < THIN_PAGE_CHARS

    for label, strong, weak in _COMPILED_SIGNATURES:
        if any(p.search(body) for p in strong):
            return label
        if weak and any(p.search(title) or (is_thin and p.search(visible)) for p in weak):
            return label
    return None


def _get_with_retry(candidate, headers):
    """
    GET a candidate, retrying only on timeout (transient). Connection and TLS
    errors are deterministic for a given host/port, so retrying them just
    doubles scan time.

    Redirects are followed so the reported code matches what a browser, curl -L,
    or any other response-code tool reports. Stopping at the first hop would
    report 308 for a host that actually answers 200, and would hide a redirect
    to a 403 login/WAF page behind a harmless 302.
    """
    last_timeout = None
    for attempt in range(TIMEOUT_RETRIES + 1):
        try:
            return requests.get(
                candidate, hooks=REDIRECT_GUARD,
                headers=headers,
                timeout=TIMEOUT,
                verify=False,
                allow_redirects=True,
            )
        except requests.exceptions.Timeout as exc:
            last_timeout = exc
            if attempt < TIMEOUT_RETRIES:
                time.sleep(RETRY_BACKOFF_SECONDS)
    raise last_timeout


def check_response_code(target):
    """
    Report the HTTP response code for a target. This is reconnaissance, not a
    vulnerability check: it carries no status/severity, because an answered
    request is a fact about the host, not a finding. A 401 on an auth-gated API
    and a 404 on an unused path are both normal.

    "Status Code" is the first hop, "Final Code" is where the request landed.
    They differ only when the target redirects.
    """
    candidates = build_target_candidates(target)
    headers = dict(HEADERS)
    candidate_errors = []

    for candidate in candidates:
        try:
            response = _get_with_retry(candidate, headers)

            first_code = response.history[0].status_code if response.history else response.status_code
            final_code = response.status_code
            reason = response.reason or ""

            if response.history:
                message = f"HTTP {first_code} -> {final_code} {reason}".strip()
            else:
                message = f"HTTP {final_code} {reason}".strip()

            result = {
                "URL": candidate,
                "Status Code": first_code,
                "Final Code": final_code,
                "Final URL": response.url,
                "Reason": reason,
                "Redirects": len(response.history),
                "Message": message,
            }

            if candidate_errors:
                failed = candidate_errors[-1]
                result["Message"] = (
                    f"{message} (measured over {candidate}: "
                    f"{failed['url']} unreachable — {failed['message']})"
                )

            placeholder = _detect_placeholder(response)
            if placeholder:
                result["Placeholder"] = placeholder
                result["Message"] = f"{result['Message']} [no live site: {placeholder}]"

            return result

        # SSLError must precede ConnectionError: it is a subclass of it.
        # Port 443 answered, so HTTPS exists but its TLS layer is broken. There
        # is no response code to report, and downgrading to HTTP would report a
        # different service's code as this target's.
        except requests.exceptions.SSLError as e:
            return {
                "URL": candidate,
                "Status Code": "N/A",
                "Final Code": "N/A",
                "Final URL": candidate,
                "Reason": "TLS_ERROR",
                "Redirects": 0,
                "Message": f"TLS handshake failed: {str(e)[:150]}",
            }
        except requests.exceptions.TooManyRedirects as e:
            return {
                "URL": candidate,
                "Status Code": "N/A",
                "Final Code": "N/A",
                "Final URL": candidate,
                "Reason": "REDIRECT_LOOP",
                "Redirects": 0,
                "Message": f"Redirect loop: {str(e)[:120]}",
            }
        except requests.exceptions.Timeout:
            candidate_errors.append({
                "url": candidate,
                "error_type": "TIMEOUT",
                "message": f"Connection timed out after {TIMEOUT_RETRIES + 1} attempt(s)",
            })
            continue
        except requests.exceptions.ConnectionError:
            candidate_errors.append({
                "url": candidate,
                "error_type": "CONNECTION_ERROR",
                "message": "Connection refused or host unreachable",
            })
            continue
        except Exception as e:
            candidate_errors.append({
                "url": candidate,
                "error_type": "ERROR",
                "message": f"Error: {str(e)[:100]}",
            })
            continue

    if candidate_errors:
        last_error = candidate_errors[-1]
        return {
            "URL": last_error["url"],
            "Status Code": "N/A",
            "Final Code": "N/A",
            "Final URL": last_error["url"],
            "Reason": last_error["error_type"],
            "Redirects": 0,
            "Message": last_error["message"],
        }

    return {
        "URL": str(target).strip(),
        "Status Code": "N/A",
        "Final Code": "N/A",
        "Final URL": str(target).strip(),
        "Reason": "UNKNOWN",
        "Redirects": 0,
        "Message": "Unknown Error",
    }


def run_response_code_scan(targets_list, max_threads=20):
    """
    Run HTTP response code scan for multiple targets in parallel.
    Returns: list of results in original target order.
    """
    valid_targets = [target for target in targets_list if target.strip()]
    results = [None] * len(valid_targets)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = {
            executor.submit(check_response_code, target): index
            for index, target in enumerate(valid_targets)
        }
        for future in concurrent.futures.as_completed(futures):
            results[futures[future]] = future.result()

    return results
