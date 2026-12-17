import math
import socket
import ssl
from datetime import datetime, timedelta, timezone

from backend.utils.parallel import non_empty, run_parallel
from backend.utils.tls_probe import EXPIRED_CODE, inspect_tls, sanitize

# Zona waktu WIB. Indonesia has no daylight saving, so a fixed offset is exact
# and needs no tz database (pytz / tzdata) in the image.
wib = timezone(timedelta(hours=7), "WIB")

VULN_INVALID_CERT = "Invalid SSL Certificate"
VULN_EXPIRING = "SSL Certificate Is About To Expire"
VULN_HOSTNAME_MISMATCH = "SSL Certificate Name Hostname Mismatch"

__all__ = ["cek_ssl_expiry", "run_ssl_scan", "sanitize"]


def _expiry(cert: dict) -> tuple[str, int] | None:
    """(expiry date in WIB as dd-mm-yyyy, whole days remaining) from a parsed certificate."""
    not_after = (cert or {}).get("notAfter")
    if not not_after:
        return None
    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc).astimezone(wib)
    days = math.ceil((expiry - datetime.now(timezone.utc)).total_seconds() / 86400)
    return expiry.strftime("%d-%m-%Y"), days


def cek_ssl_expiry(domain, port=443, warning_days=30):
    """
    Browser-equivalent certificate check: trust chain, hostname and expiry.

    Statuses: VALID; WARNING (expiring within ``warning_days``, or a trusted
    certificate issued for another name); EXPIRED and INSECURE (expired or
    untrusted: every client rejects it); Error (could not check).
    """
    result = {
        "URL": f"https://{domain}",
        "Status": "Error",
        "Sisa Hari": "-",
        "Expired Date": "-",
        "Detail": "-",
        "vuln_name": None,
    }

    outcome = inspect_tls(domain, port)

    if outcome.error is not None:
        error = outcome.error
        if isinstance(error, ssl.SSLError):
            result["Status"] = "INSECURE"
            result["Detail"] = "Self-Signed / Handshake Failed"
            result["vuln_name"] = VULN_INVALID_CERT
        elif isinstance(error, (socket.timeout, TimeoutError)):
            result["Detail"] = "Connection Timeout (Web Down)"
        elif isinstance(error, socket.gaierror):
            result["Detail"] = "DNS Error (Domain not found)"
        else:
            result["Detail"] = str(error)[:200]
        return result

    expiry = _expiry(outcome.cert) if outcome.cert else None
    if expiry:
        result["Expired Date"], result["Sisa Hari"] = expiry

    if outcome.verify_code is not None:
        if outcome.hostname_mismatch:
            result["Status"] = "WARNING"
            result["Detail"] = "Hostname Mismatch"
            result["vuln_name"] = VULN_HOSTNAME_MISMATCH
            # The name is wrong, but the dates still matter: report expiry too.
            if expiry and expiry[1] < 0:
                result["Status"] = "EXPIRED"
                result["Detail"] = "Hostname Mismatch; certificate has expired"
            elif expiry and expiry[1] < warning_days:
                result["Detail"] = f"Hostname Mismatch; expiring soon ({expiry[1]} days)"
        elif outcome.verify_code == EXPIRED_CODE:
            result["Status"] = "EXPIRED"
            result["Detail"] = f"Certificate verification failed: {outcome.verify_message}"
            result["vuln_name"] = VULN_INVALID_CERT
        else:
            # Untrusted chain, self-signed, revoked...: rejected by every browser.
            result["Status"] = "INSECURE"
            result["Detail"] = f"Certificate verification failed: {outcome.verify_message}"
            result["vuln_name"] = VULN_INVALID_CERT
        return result

    if not expiry:
        result["Detail"] = "Certificate has no expiry date"
        return result

    days_remaining = expiry[1]
    if days_remaining < 0:
        result["Status"] = "EXPIRED"
        result["Detail"] = "Certificate has expired"
        result["vuln_name"] = VULN_INVALID_CERT
    elif days_remaining < warning_days:
        result["Status"] = "WARNING"
        result["Detail"] = f"Expiring soon ({days_remaining} days)"
        result["vuln_name"] = VULN_EXPIRING
    else:
        result["Status"] = "VALID"
        result["Detail"] = "Certificate is valid"
    return result


def run_ssl_scan(targets: list[str], max_threads: int = 20) -> list[dict]:
    results = run_parallel(lambda domain: cek_ssl_expiry(domain), [sanitize(t) for t in non_empty(targets)], max_threads)
    return [r for r in results if r is not None]
