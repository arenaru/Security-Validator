import requests

from backend.utils.parallel import non_empty, run_parallel
from backend.utils.target_resolver import REDIRECT_GUARD, USER_AGENT, build_target_candidates

# Konfigurasi
TIMEOUT = 10
HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
}

# Markers that only a Laravel debug/Ignition page prints: enough on any response.
DEBUG_SIGNATURES = (
    "Whoops! There was an error.",
    "Spatie\\Ignition",
    "Facade\\Ignition",
    "window.ignition",
    "can_execute_commands",
)

# Framework internals that leak in a stack trace. They count only on an error
# response (4xx/5xx), where a debug page would put them; on a normal page they
# can be ordinary text (docs, blog posts, a code sample).
TRACE_SIGNATURES = (
    "vendor/laravel/framework",
    "Illuminate\\Routing\\Pipeline",
    "MethodNotAllowedHttpException",
    "NotFoundHttpException",
    "RoutesRequests.php",
)

# Dropped on purpose: "Lumen" (any page mentioning the word, and Lumen's own
# root banner is a version string, not debug mode) and "sf-dump" (Symfony's
# dumper, not Laravel-specific).


def get_signatures():
    return DEBUG_SIGNATURES + TRACE_SIGNATURES


def find_signature(response):
    """The first debug marker in a response, honoring the error-only rule above."""
    text = getattr(response, "text", "") or ""
    for sig in DEBUG_SIGNATURES:
        if sig in text:
            return sig
    status = getattr(response, "status_code", 0) or 0
    if isinstance(status, int) and status >= 400:
        for sig in TRACE_SIGNATURES:
            if sig in text:
                return sig
    return None


def scan_single_target(target):
    candidate_urls = build_target_candidates(target)
    last_error = None

    for url in candidate_urls:
        # Default Result
        result = {
            "URL": url,
            "status": "SECURE",
            "payload": "-",
            "finding": "Debug mode disabled",
            "vuln_name": None # <--- Field Wajib untuk PDF Gen
        }

        endpoints = [
            url,
            f"{url}/index.php",
            f"{url}/api/index.php"
        ]

        methods = ['PUT', 'PATCH', 'DELETE', 'POST']

        session = requests.Session()
        try:
            # --- PHASE 1: Ignition RCE Check (CRITICAL) ---
            target_ign = f"{url}/_ignition/health-check"
            try:
                r_health = session.get(target_ign, hooks=REDIRECT_GUARD, headers=HEADERS, timeout=TIMEOUT, verify=False)
            except requests.exceptions.RequestException:
                # One slow or blocked path must not hide phases 2 and 3.
                r_health = None
            if r_health is not None and r_health.status_code == 200 and "can_execute_commands" in r_health.text:
                result["status"] = "CRITICAL"
                result["payload"] = f"GET {target_ign}"
                result["finding"] = "Ignition RCE Exposed"
                # RCE biasanya efek dari Debug Mode yang terekspos juga
                # Kita mapping ke nama standar agar kedetect Severity-nya
                result["vuln_name"] = "Laravel debug mode enabled"
                return result

            # --- PHASE 2: Method Fuzzing (WARNING) ---
            for endpoint in endpoints:
                for method in methods:
                    try:
                        resp = session.request(
                            method=method, hooks=REDIRECT_GUARD,
                            url=endpoint,
                            headers=HEADERS,
                            timeout=TIMEOUT,
                            verify=False
                        )

                        sig = find_signature(resp)
                        if sig:
                            result["status"] = "WARNING"
                            path_only = endpoint.replace(url, "") or "/"
                            result["payload"] = f"{method} {path_only}"
                            result["finding"] = f"Signature Found: {sig}"
                            # Mapping ke nama standar Acunetix
                            result["vuln_name"] = "Laravel debug mode enabled"
                            return result
                    except requests.exceptions.RequestException:
                        continue

            # --- PHASE 3: 404 Trigger (WARNING) ---
            bad_path = "/halaman_ini_pasti_tidak_ada_12345"
            r_404 = session.get(f"{url}{bad_path}", hooks=REDIRECT_GUARD, headers=HEADERS, timeout=TIMEOUT, verify=False)
            sig = find_signature(r_404)
            if sig:
                result["status"] = "WARNING"
                result["payload"] = f"GET {bad_path}"
                result["finding"] = f"Signature Found: {sig}"
                # Mapping ke nama standar Acunetix
                result["vuln_name"] = "Laravel debug mode enabled"
                return result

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

def run_laravel_scan(targets_list, max_threads=20):
    """Laravel debug check for every target in parallel, in input order."""
    results = run_parallel(lambda target: scan_single_target(target), non_empty(targets_list), max_threads)
    return [r for r in results if r is not None]
