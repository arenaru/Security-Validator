import ssl
import socket
import concurrent.futures
from datetime import datetime
from urllib.parse import urlparse
import pytz
import math

# Zona waktu WIB
wib = pytz.timezone('Asia/Jakarta')

def sanitize(domain):
    domain = domain.strip()
    if domain.startswith("http://") or domain.startswith("https://"):
        domain = urlparse(domain).netloc
    domain = domain.split("/")[0]
    if ":" in domain:
        domain = domain.split(":")[0]
    return domain

def cek_ssl_expiry(domain, port=443, warning_days=30):
    # KEMBALI KE MODE STRICT (Standard Browser Check)
    # Ini akan otomatis Error jika Hostname Mismatch atau Self-Signed
    context = ssl.create_default_context()
    
    result = {
        "URL": f"https://{domain}",
        "Status": "Error",       # Default Status
        "Sisa Hari": "-",
        "Expired Date": "-",
        "Detail": "-",            # <--- KOLOM BARU
        "vuln_name": None
    }
    
    try:
        with socket.create_connection((domain, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                
                # Parsing Tanggal
                expiry_date_utc = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                expiry_date_wib = expiry_date_utc.replace(tzinfo=pytz.utc).astimezone(wib)
                now = datetime.now(pytz.utc).astimezone(wib)
                delta = expiry_date_wib - now
                days_remaining = math.ceil(delta.total_seconds() / 86400)

                # Isi Data Tanggal
                result["Expired Date"] = expiry_date_wib.strftime('%d-%m-%Y')
                result["Sisa Hari"] = days_remaining
                
                # Logic Status (Hanya Valid / Warning / Expired)
                if days_remaining < 0:
                    result["Status"] = "EXPIRED"
                    result["Detail"] = "Certificate has expired"
                    result["vuln_name"] = "Invalid SSL Certificate" # Match with Acunetix
                elif days_remaining < warning_days:
                    result["Status"] = "WARNING"
                    result["Detail"] = f"Expiring soon ({days_remaining} days)"
                    result["vuln_name"] = "SSL Certificate Is About To Expire" # Match with Acunetix
                else:
                    result["Status"] = "VALID"
                    result["Detail"] = "Certificate is valid"
                    result["vuln_name"] = None # No vulnerability
                    
    # --- CERTIFICATE ERROR HANDLING ---
    except ssl.SSLCertVerificationError as e:
        # ssl.CertificateError is an alias of this class, so branch on the code.
        result["Status"] = "WARNING"
        if e.verify_code in (62, 64):  # hostname / IP address mismatch
            result["Detail"] = "Hostname Mismatch"
            result["vuln_name"] = "SSL Certificate Name Hostname Mismatch" # [MATCH ACUNETIX]
        else:
            if e.verify_code == 10:
                result["Status"] = "EXPIRED"
            result["Detail"] = f"Certificate verification failed: {e.verify_message}"
            result["vuln_name"] = "Invalid SSL Certificate" # [MATCH ACUNETIX]
    except ssl.SSLError as e:
        result["Status"] = "WARNING"
        result["Detail"] = "Self-Signed / Handshake Failed"
        result["vuln_name"] = "Invalid SSL Certificate" # [MATCH ACUNETIX]
    except socket.timeout:
        result["Status"] = "Error"
        result["Detail"] = "Connection Timeout (Web Down)"
        result["vuln_name"] = None
    except socket.gaierror:
        result["Status"] = "Error"
        result["Detail"] = "DNS Error (Domain not found)"
        result["vuln_name"] = None
    except Exception as e:
        result["Status"] = "Error"
        result["Detail"] = str(e)
        result["vuln_name"] = None
    
    return result

def run_ssl_scan(targets: list[str], max_threads: int = 20) -> list[dict]:
    valid = [sanitize(t) for t in targets if t and t.strip()]
    results = [None] * len(valid)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = {
            executor.submit(cek_ssl_expiry, domain): index
            for index, domain in enumerate(valid)
        }
        for future in concurrent.futures.as_completed(futures):
            results[futures[future]] = future.result()

    return [r for r in results if r is not None]
