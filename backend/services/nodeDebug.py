import requests

from backend.utils.parallel import non_empty, run_parallel
from backend.utils.target_resolver import REDIRECT_GUARD, USER_AGENT, build_target_candidates

TIMEOUT = 10
HEADERS = {
    "User-Agent": USER_AGENT,
    "Content-Type": "application/json", 
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
}

# --- UPDATE: Dibuat List Payload ---
# 1. z=1 (Invalid token di awal)
# 2. {"test": (JSON kepotong/Unexpected end of input)
# 3. 'single_quotes' (JSON wajib double quotes, ini sering bikin parser error)
BAD_PAYLOADS = [
    "z=1", 
    '{"test":', 
    "'invalid_json'"
]

SIGNATURES = (
    "SyntaxError: Unexpected token",
    "node_modules/body-parser",
    "node_modules/express",
    "/var/www/node_modules",
    "at JSON.parse (<anonymous>)",
    "ReferenceError:",
    "TypeError:",
    "at createStrictSyntaxError",
    "Unexpected end of JSON input",  # Signature baru untuk payload {"test":
)


def get_signatures():
    return SIGNATURES


def scan_single_target(target):
    candidate_urls = build_target_candidates(target)
    signatures = get_signatures()
    last_error = None

    for url in candidate_urls:
        result = {
            "URL": url,
            "status": "SECURE",
            "payload": "-",
            "finding": "No Stack Trace exposed",
            "vuln_name": None # <--- Field Wajib untuk PDF Gen
        }

        methods_to_try = ["POST", "PUT", "GET"]
        request_succeeded = False

        session = requests.Session()
        try:
            # Loop Method (POST/PUT/GET)
            for method in methods_to_try:
                # Loop Payload (Coba berbagai jenis sampah)
                for payload in BAD_PAYLOADS:
                    try:
                        response = session.request(
                            method=method, hooks=REDIRECT_GUARD,
                            url=url,
                            headers=HEADERS,
                            data=payload,
                            timeout=TIMEOUT,
                            verify=False
                        )
                        request_succeeded = True

                        if response.status_code in [400, 500]:
                            for sig in signatures:
                                if sig in response.text:
                                    result["status"] = "WARNING"
                                    # Catat payload mana yang tembus
                                    result["payload"] = f"{method} (Body: '{payload}')"
                                    result["finding"] = f"Debug Trace Leak: {sig}"

                                    # Mapping ke nama standar Acunetix (High Severity)
                                    result["vuln_name"] = "Node.js Running in Development Mode"
                                    return result
                    except requests.exceptions.RequestException:
                        continue

            if not request_succeeded:
                raise requests.exceptions.ConnectionError("No response from target")

            return result

        except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as e:
            last_error = (url, str(e))
            continue
        except Exception as e:
            last_error = (url, str(e))
            continue
        finally:
            session.close()

    if last_error:
        return {
            "URL": last_error[0],
            "status": "ERROR",
            "payload": "-",
            "finding": last_error[1],
            "vuln_name": None
        }

    return {
        "URL": target.strip(),
        "status": "ERROR",
        "payload": "-",
        "finding": "Unknown Error",
        "vuln_name": None
    }

def run_node_scan(targets_list, max_threads=20):
    """Node.js debug check for every target in parallel, in input order."""
    results = run_parallel(lambda target: scan_single_target(target), non_empty(targets_list), max_threads)
    return [r for r in results if r is not None]
