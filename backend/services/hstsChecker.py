import requests
import urllib3
import concurrent.futures

from backend.utils.target_resolver import build_target_candidates, REDIRECT_GUARD

# Disable SSL warnings for cleaner output
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ============================
# CONFIGURATION
# ============================
TIMEOUT = 10
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0.0.0 Safari/537.36"


def run_hsts_scan(targets, max_threads=20):
    """
    Fungsi utama untuk scanning HSTS yang dipanggil oleh scanner_engine.py.
    Mengembalikan tuple (list_aman, list_vuln).
    """
    results_aman = []
    results_gagal = []
    
    # Fungsi worker untuk 1 URL
    def scan_single(url):
        candidates = build_target_candidates(url)
        headers = {'User-Agent': USER_AGENT}
        last_error = None
        last_not_found = None

        for target in candidates:
            try:
                # allow_redirects=True PENTING: Header HSTS harus ada di final destination
                r = requests.get(target, hooks=REDIRECT_GUARD, headers=headers, timeout=TIMEOUT, verify=False, allow_redirects=True)

                if r.status_code == 404:
                    last_not_found = f"{target} | NOT_FOUND | 404 | Not Found"
                    continue

                # Cek Header HSTS (Case Insensitive sudah di-handle requests.headers)
                hsts = r.headers.get('Strict-Transport-Security')
                if hsts:
                    # Cek Robustness: max-age=0 artinya HSTS sengaja dimatikan
                    if "max-age=0" in hsts.lower():
                        return False, f"{target} | HTTP Strict Transport Security (HSTS) Policy Not Enabled"

                    # Jika header HSTS ada, anggap valid terlepas dari status code
                    return True, f"{target} | {hsts}"

                if r.status_code not in (200, 302, 400):
                    reason = r.reason or "Unexpected Response"
                    return False, f"{target} | HTTP_STATUS | {r.status_code} | {reason}"

                # [VULN] HSTS hilang sama sekali
                return False, f"{target} | HTTP Strict Transport Security (HSTS) Policy Not Enabled"

            # --- ERROR HANDLING ---
            except requests.exceptions.Timeout:
                last_error = f"{target} | ERROR | Connection Timeout"
                continue
            except requests.exceptions.ConnectionError:
                last_error = f"{target} | ERROR | Connection Refused / Down"
                continue
            except Exception as e:
                last_error = f"{target} | ERROR | {str(e)}"
                continue

        if last_not_found:
            return False, last_not_found

        return False, last_error if last_error else f"{url.strip()} | ERROR | Unknown Error"

    # --- EKSEKUSI PARALLEL ---
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
        # Submit task
        futures = {executor.submit(scan_single, url): url for url in targets}
        
        # Collect result
        for future in concurrent.futures.as_completed(futures):
            is_secure, message = future.result()
            
            if is_secure:
                results_aman.append(message)
            else:
                # Filter: Hanya masukkan ke list gagal jika itu benar-benar VULN atau ERROR
                # Pesan format: "URL | PESAN"
                results_gagal.append(message)
            
    return results_aman, results_gagal
