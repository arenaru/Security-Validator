"""Regression tests for the urgent roadmap fixes."""
import inspect
import ssl
import threading
from unittest import mock

import pytest
import requests
from openpyxl import load_workbook
from pydantic import TypeAdapter, ValidationError
from requests.adapters import BaseAdapter

from backend.controllers import scan_controller
from backend.models.scan_models import ModuleResult, ResultStatus, ScanJob, normalize_result_status
from backend.schemas.scan_schemas import ScanCreateRequest
from backend.services import certifExpired, ipCountry, sslHostnameMismatch
from backend.services.scan_service import InMemoryScanStore, ScanService
from backend.utils import scanner_engine, target_resolver


def _addr(ip):
    return lambda host, port: [(target_resolver.socket.AF_INET, 1, 6, "", (ip, 0))]


# --- 1. Guardrails ---------------------------------------------------------

@pytest.mark.parametrize("options", [
    {"parallelism": 0}, {"parallelism": 500},
    {"timeout_seconds": 0}, {"timeout_seconds": 999999},
])
def test_request_rejects_out_of_range_options(options):
    body = {"targets": ["example.com"], "modules": ["SSL Certificate Check"], "options": options}
    with pytest.raises(ValidationError):
        TypeAdapter(ScanCreateRequest).validate_python(body)


def test_client_cannot_enable_private_targets(monkeypatch):
    monkeypatch.delenv("SECVAL_ALLOW_PRIVATE_TARGETS", raising=False)
    monkeypatch.setattr(target_resolver.socket, "getaddrinfo", _addr("10.0.0.5"))
    request = TypeAdapter(ScanCreateRequest).validate_python({
        "targets": ["internal.example.com"],
        "modules": ["SSL Certificate Check"],
        "options": {"allow_private_targets": True},
    })
    with pytest.raises(ValueError, match="blocked network range"):
        ScanService(store=InMemoryScanStore()).create_job(request)


class _RedirectingAdapter(BaseAdapter):
    def __init__(self):
        super().__init__()
        self.requested = []

    def send(self, request, **kwargs):
        self.requested.append(request.url)
        response = requests.Response()
        response.request, response.url = request, request.url
        response._content, response._content_consumed = b"", True
        if "public.example.com" in request.url:
            response.status_code = 302
            response.headers["Location"] = "http://internal.example.com/admin"
        else:
            response.status_code = 200
        return response

    def close(self):
        pass


def test_redirect_to_private_address_is_not_followed(monkeypatch):
    monkeypatch.delenv("SECVAL_ALLOW_PRIVATE_TARGETS", raising=False)
    monkeypatch.setattr(target_resolver.socket, "getaddrinfo", _addr("10.0.0.5"))
    adapter = _RedirectingAdapter()
    session = requests.Session()
    session.mount("http://", adapter)

    with pytest.raises(requests.exceptions.RequestException, match="blocked network range"):
        session.get("http://public.example.com", hooks=target_resolver.REDIRECT_GUARD)
    assert adapter.requested == ["http://public.example.com/"]


def test_report_neutralizes_formulas_and_control_characters():
    service = ScanService(store=InMemoryScanStore())
    job = ScanJob(targets=["example.com"], modules=["HSTS Security Check"])
    job.results["HSTS Security Check"] = [ModuleResult.from_legacy(
        "HSTS Security Check",
        {"URL": "https://example.com", "Status": "SECURE", "Detail": "=1+1\x01"},
    )]
    service.store.save(job)

    sheet = load_workbook(__import__("io").BytesIO(service.build_xlsx_report(job.scan_id)))["HSTS Security Check"]
    cell = sheet["D2"]
    assert cell.data_type == "s"
    assert cell.value == "'=1+1"


# --- 2. Correct findings ---------------------------------------------------

def _run_with_verify_error(check, code):
    error = ssl.SSLCertVerificationError(1, "certificate verify failed")
    error.verify_code, error.verify_message = code, "reason"
    context = mock.MagicMock()
    context.wrap_socket.side_effect = error
    with mock.patch("ssl.create_default_context", return_value=context), \
            mock.patch("socket.create_connection"):
        return check("example.com")


@pytest.mark.parametrize("code,status,vuln", [
    (62, "WARNING", "SSL Certificate Name Hostname Mismatch"),
    (10, "EXPIRED", "Invalid SSL Certificate"),
    # Untrusted chain (here: self-signed in chain) is rejected by every browser.
    (18, "INSECURE", "Invalid SSL Certificate"),
])
def test_expiry_check_names_the_real_certificate_problem(code, status, vuln):
    result = _run_with_verify_error(certifExpired.cek_ssl_expiry, code)
    assert (result["Status"], result["vuln_name"]) == (status, vuln)


@pytest.mark.parametrize("code,vuln", [
    (62, "SSL Certificate Name Hostname Mismatch"), (10, None), (18, None),
])
def test_hostname_check_only_reports_real_mismatches(code, vuln):
    result = _run_with_verify_error(sslHostnameMismatch.check_ssl_hostname_mismatch, code)
    assert result["vuln_name"] == vuln
    assert (result["Detail"] == "Hostname Mismatch") is (vuln is not None)


@pytest.mark.parametrize("raw,expected", [
    ("DISCLOSURE", ResultStatus.WARNING),
    ("CONNECTION_ERROR", ResultStatus.ERROR),
    ("REQUEST_ERROR", ResultStatus.ERROR),
])
def test_status_vocabulary(raw, expected):
    assert normalize_result_status(raw) is expected


# --- 4. Responsiveness -----------------------------------------------------

def test_blocking_routes_are_not_coroutines():
    assert not inspect.iscoroutinefunction(scan_controller.create_scan)
    assert not inspect.iscoroutinefunction(scan_controller.download_scan_report)


def test_every_module_gets_its_own_engine_worker(monkeypatch):
    names = ["run_ssl_scan", "run_hsts_scan", "check_security_headers", "run_cookie_scan",
             "run_cookie_httponly_scan", "run_response_code_scan", "run_laravel_scan",
             "run_node_scan", "run_php_scan", "run_ip_country_scan",
             "run_ssl_hostname_mismatch_scan"]
    modules = ["SSL Certificate Check", "HSTS Security Check", "Security Headers Check",
               "Cookie Secure Flag", "Cookie HttpOnly Flag", "Response Code Check",
               "Laravel Debug Mode", "Node.js Debug Mode", "PHP Version Disclosure",
               "IP Country Lookup", "SSL Certificate Hostname Mismatch"]
    # Passes only if all modules are running at the same time.
    barrier = threading.Barrier(len(names), timeout=5)
    monkeypatch.setattr(scanner_engine.concurrent.futures.thread.os, "cpu_count", lambda: 1)
    for name in names:
        monkeypatch.setattr(scanner_engine, name, lambda targets, threads: barrier.wait() and [])

    errors = [err for _, _, err in scanner_engine.iter_scanning_engine_results(["a"], modules, timeout=10)]
    assert errors == [None] * len(modules)


# --- 5. IP lookup ----------------------------------------------------------

def test_ip_lookup_is_chunked_and_isolates_failures(monkeypatch):
    sizes = []

    def fake_batch(ips):
        sizes.append(len(ips))
        if len(sizes) == 2:
            raise RuntimeError("429")
        return {ip: {"status": "success", "country": "X", "query": ip} for ip in ips}

    monkeypatch.setattr(ipCountry, "_resolve_to_ip",
                        lambda t: (t, f"93.184.{int(t[1:]) // 250}.{int(t[1:]) % 250}", None))
    monkeypatch.setattr(ipCountry, "_batch_lookup", fake_batch)

    results = ipCountry.run_ip_country_scan([f"t{i}" for i in range(150)])

    assert sizes == [100, 50]
    assert [r["Status"] for r in results] == ["INFO"] * 100 + ["ERROR"] * 50
