import socket
import ssl

from backend.utils.parallel import non_empty, run_parallel
from backend.utils.tls_probe import inspect_tls, sanitize

VULN_NAME_HOSTNAME_MISMATCH = "SSL Certificate Name Hostname Mismatch"

__all__ = ["check_ssl_hostname_mismatch", "run_ssl_hostname_mismatch_scan", "sanitize"]


def check_ssl_hostname_mismatch(domain, port=443):
    """
    Report only real hostname mismatches. Other certificate problems (expired,
    untrusted) belong to "SSL Certificate Check"; here they mean the name could
    not be confirmed either way, which is not a finding (INFO).
    """
    result = {
        "URL": f"https://{domain}",
        "Status": "Error",
        "Detail": "-",
        "vuln_name": None,
    }

    outcome = inspect_tls(domain, port)

    if outcome.error is not None:
        error = outcome.error
        if isinstance(error, ssl.SSLError):
            result["Detail"] = f"TLS handshake failed: {str(error)[:150]}"
        elif isinstance(error, (socket.timeout, TimeoutError)):
            result["Detail"] = "Connection Timeout (Web Down)"
        elif isinstance(error, socket.gaierror):
            result["Detail"] = "DNS Error (Domain not found)"
        else:
            result["Detail"] = str(error)[:200]
        return result

    if outcome.hostname_mismatch:
        result["Status"] = "WARNING"
        result["Detail"] = "Hostname Mismatch"
        result["vuln_name"] = VULN_NAME_HOSTNAME_MISMATCH
    elif outcome.verify_code is not None:
        # Verification stopped earlier, so the name was never confirmed either way.
        result["Status"] = "INFO"
        result["Detail"] = f"Hostname not verified: {outcome.verify_message}"
    else:
        result["Status"] = "VALID"
        result["Detail"] = "Hostname matches certificate"

    return result


def run_ssl_hostname_mismatch_scan(targets: list[str], max_threads: int = 20) -> list[dict]:
    results = run_parallel(
        lambda domain: check_ssl_hostname_mismatch(domain), [sanitize(t) for t in non_empty(targets)], max_threads
    )
    return [r for r in results if r is not None]
