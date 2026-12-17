"""Tests for the logic and efficiency audit fixes."""
import ssl
import threading
import time
from unittest import mock

import pytest
import requests
from openpyxl import load_workbook

from backend.models.scan_models import ModuleResult, ScanJob, ScanJobStatus, ScanOptions
from backend.schemas.scan_schemas import ScanCreateRequest
from backend.services import (
    certifExpired,
    cookieHttpOnly,
    cookieSecure,
    headerCheck,
    hstsChecker,
    laravelCheck,
    scan_service as scan_service_module,
    sslHostnameMismatch,
)
from backend.services.scan_service import InMemoryScanStore, ScanService
from backend.utils import http_fetch, parallel, scanner_engine, target_resolver
from backend.utils.cookies import cookie_flags
from backend.utils.http_fetch import HopSnapshot, PageSnapshot
from requests.structures import CaseInsensitiveDict


def _patch_pipeline(monkeypatch):
    monkeypatch.setattr(scan_service_module, "validate_target_safety", lambda *a, **k: None)
    monkeypatch.setattr(scan_service_module, "resolve_targets", lambda t, **k: list(t))
    monkeypatch.setattr(scan_service_module, "probe_targets", lambda t, **k: {})


def _page(status=200, headers=None, url="https://example.com", set_cookies=(), history=(), text=""):
    return PageSnapshot(
        url=url, status_code=status, reason="", headers=CaseInsensitiveDict(headers or {}),
        set_cookies=tuple(set_cookies), history=tuple(history), text=text,
    )


# --- Engine -----------------------------------------------------------------

def test_timeout_yields_finished_modules_exactly_once(monkeypatch):
    release = threading.Event()
    monkeypatch.setattr(scanner_engine, "run_hsts_scan", lambda targets, threads: [{"URL": "a", "Status": "SECURE"}])
    monkeypatch.setattr(scanner_engine, "check_security_headers", lambda targets, threads: release.wait(10) and [])

    try:
        yielded = list(scanner_engine.iter_scanning_engine_results(
            ["a"], ["HSTS Security Check", "Security Headers Check"], timeout=1,
        ))
    finally:
        release.set()

    names = [name for name, _, _ in yielded]
    assert sorted(names) == ["HSTS Security Check", "Security Headers Check"]
    errors = {name: err for name, _, err in yielded}
    assert errors["HSTS Security Check"] is None
    assert "timeout" in str(errors["Security Headers Check"]).lower()


def test_cancel_stops_waiting_and_tells_modules_to_stop(monkeypatch):
    cancel = threading.Event()
    seen_stop = {}

    def slow_module(targets, threads):
        stop = parallel.current_stop_event()
        stop.wait(10)
        seen_stop["set"] = stop.is_set()
        return []

    monkeypatch.setattr(scanner_engine, "run_hsts_scan", slow_module)
    threading.Timer(0.3, cancel.set).start()

    start = time.monotonic()
    yielded = list(scanner_engine.iter_scanning_engine_results(
        ["a"], ["HSTS Security Check"], timeout=30, cancel_event=cancel,
    ))
    assert time.monotonic() - start < 5
    assert "cancelled" in str(yielded[0][2])
    time.sleep(0.2)
    assert seen_stop.get("set") is True


def test_run_parallel_skips_unstarted_items_after_stop():
    stop = threading.Event()
    parallel.set_stop_event(stop)
    calls = []

    def work(item):
        calls.append(item)
        stop.set()
        return item

    try:
        results = parallel.run_parallel(work, [1, 2, 3, 4], max_threads=1)
    finally:
        parallel.set_stop_event(None)
    assert calls == [1]
    assert results == [1, None, None, None]


# --- Job status -------------------------------------------------------------

def test_every_module_failing_is_failed_not_partial(monkeypatch):
    _patch_pipeline(monkeypatch)

    def boom(targets, threads):
        raise RuntimeError("module crashed")

    monkeypatch.setattr(scanner_engine, "run_hsts_scan", boom)
    monkeypatch.setattr(scanner_engine, "check_security_headers", boom)

    service = ScanService(store=InMemoryScanStore())
    job = service.create_job(ScanCreateRequest(
        targets=["example.com"], modules=["HSTS Security Check", "Security Headers Check"],
    ))
    finished = service.run_scan(job.scan_id)

    assert finished.status == ScanJobStatus.FAILED
    # Failed modules count every target of the batch as an error, not one per module.
    assert finished.counts["HSTS Security Check"]["error"] == 1


def test_crash_in_later_batch_keeps_earlier_results_as_partial(monkeypatch):
    _patch_pipeline(monkeypatch)
    monkeypatch.setattr(scan_service_module, "TARGET_BATCH_SIZE", 1)
    monkeypatch.setattr(scanner_engine, "run_hsts_scan",
                        lambda targets, threads: [{"URL": targets[0], "Status": "SECURE", "Detail": "ok"}])
    calls = {"n": 0}

    def flaky_probe(targets, **kwargs):
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("probe blew up")
        return {}

    monkeypatch.setattr(scan_service_module, "probe_targets", flaky_probe)

    service = ScanService(store=InMemoryScanStore())
    job = service.create_job(ScanCreateRequest(targets=["a.example.com", "b.example.com"], modules=["HSTS Security Check"]))
    finished = service.run_scan(job.scan_id)

    assert finished.status == ScanJobStatus.PARTIAL
    assert len(finished.results["HSTS Security Check"]) == 1


def test_cancel_pending_job_never_runs(monkeypatch):
    _patch_pipeline(monkeypatch)
    ran = []
    monkeypatch.setattr(scanner_engine, "run_hsts_scan", lambda targets, threads: ran.append(1) or [])

    service = ScanService(store=InMemoryScanStore())
    job = service.create_job(ScanCreateRequest(targets=["example.com"], modules=["HSTS Security Check"]))
    service.cancel(job.scan_id)
    service.run_scan(job.scan_id)

    assert ran == []
    assert job.status == ScanJobStatus.FAILED
    assert any("cancelled" in e.message for e in job.errors)


def test_status_snapshot_does_not_share_live_lists(monkeypatch):
    service = ScanService(store=InMemoryScanStore())
    job = ScanJob(targets=["a"], modules=["HSTS Security Check"])
    job.results["HSTS Security Check"] = []
    service.store.save(job)

    snapshot = service.get_status(job.scan_id)
    job.results["HSTS Security Check"].append(ModuleResult.from_legacy("HSTS Security Check", {"URL": "a"}))
    job.results["New Module"] = []

    assert snapshot.results == {"HSTS Security Check": []}
    assert service.get_status(job.scan_id, include_results=False).results is None


# --- Job creation -----------------------------------------------------------

def test_duplicate_modules_and_targets_are_dropped(monkeypatch):
    _patch_pipeline(monkeypatch)
    service = ScanService(store=InMemoryScanStore())
    job = service.create_job(ScanCreateRequest(
        targets=["a.example.com", "A.example.com/", " a.example.com ", "b.example.com"],
        modules=["HSTS Security Check", "HSTS Security Check"],
    ))
    assert job.targets == ["a.example.com", "b.example.com"]
    assert job.modules == ["HSTS Security Check"]


def test_targets_with_explicit_port_are_skipped(monkeypatch):
    monkeypatch.setattr(scan_service_module, "validate_target_safety", lambda *a, **k: None)
    service = ScanService(store=InMemoryScanStore())
    job = service.create_job(ScanCreateRequest(
        targets=["https://app.example.com:8443", "plain.example.com"], modules=["HSTS Security Check"],
    ))
    assert job.targets == ["plain.example.com"]
    assert "port 8443" in job.skipped_targets[0].reason


def test_explicit_port_helper():
    assert target_resolver.explicit_port("example.com") is None
    assert target_resolver.explicit_port("example.com:8080") == 8080
    assert target_resolver.explicit_port("https://example.com:443/x") == 443
    with pytest.raises(target_resolver.UnsafeTargetError):
        target_resolver.explicit_port("example.com:99999")


# --- Module verdicts --------------------------------------------------------

def test_cookie_flag_requires_every_set_cookie_line():
    flags = cookie_flags(["session=1; Path=/", "session=2; Secure; HttpOnly", "pref=x; Secure; HttpOnly"])
    assert flags["session"] == {"secure": False, "httponly": False}
    assert flags["pref"] == {"secure": True, "httponly": True}


def test_cookie_modules_see_cookies_from_every_hop(monkeypatch):
    hop = HopSnapshot(url="http://example.com", status_code=301, reason="", set_cookies=("sid=1; Path=/",))
    page = _page(set_cookies=("sid=2; Secure; HttpOnly",), history=(hop,))
    monkeypatch.setattr(cookieSecure, "fetch_page", lambda url: page)
    monkeypatch.setattr(cookieHttpOnly, "fetch_page", lambda url: page)

    assert cookieSecure.check_cookie_security("https://example.com")["status"] == "VULNERABLE"
    assert cookieHttpOnly.check_cookie_httponly("https://example.com")["status"] == "VULNERABLE"


def test_hsts_is_judged_on_any_status_code(monkeypatch):
    monkeypatch.setattr(hstsChecker, "fetch_page", lambda url: _page(status=401))
    row = hstsChecker.check_hsts("https://api.example.com")
    assert row["Status"] == "INSECURE"
    assert "HTTP 401" in row["Detail"]

    monkeypatch.setattr(hstsChecker, "fetch_page",
                        lambda url: _page(status=404, headers={"Strict-Transport-Security": "max-age=31536000"}))
    assert hstsChecker.check_hsts("https://example.com")["Status"] == "SECURE"


@pytest.mark.parametrize("header,status", [
    ("max-age=0", "INSECURE"),
    ("max-age=031536000; includeSubDomains", "SECURE"),
    ('max-age="300"', "SECURE"),
    ("includeSubDomains", "INSECURE"),
])
def test_hsts_max_age_is_parsed_as_a_number(monkeypatch, header, status):
    monkeypatch.setattr(hstsChecker, "fetch_page", lambda url: _page(headers={"Strict-Transport-Security": header}))
    assert hstsChecker.check_hsts("https://example.com")["Status"] == status


def test_hsts_over_plain_http_does_not_count(monkeypatch):
    page = _page(url="http://example.com/", headers={"Strict-Transport-Security": "max-age=31536000"})
    monkeypatch.setattr(hstsChecker, "fetch_page", lambda url: page)
    assert hstsChecker.check_hsts("http://example.com")["Status"] == "INSECURE"


def test_security_headers_are_judged_on_a_404(monkeypatch):
    monkeypatch.setattr(headerCheck, "fetch_page", lambda url: _page(status=404, headers={"X-Frame-Options": "DENY"}))
    row = headerCheck._check_single_target("https://example.com")
    assert row["Status"] == "VULNERABLE"
    assert row["Status Code"] == 404
    assert row["Score"] == "1/6"


class _Resp:
    def __init__(self, status, text):
        self.status_code, self.text = status, text


def test_laravel_generic_words_on_a_normal_page_are_not_findings():
    assert laravelCheck.find_signature(_Resp(200, "Lumen lighting | sf-dump | NotFoundHttpException docs")) is None
    assert laravelCheck.find_signature(_Resp(500, "at vendor/laravel/framework/src")) == "vendor/laravel/framework"
    assert laravelCheck.find_signature(_Resp(200, "<script>window.ignition = {}</script>")) == "window.ignition"


def test_laravel_health_check_failure_does_not_skip_other_phases(monkeypatch):
    class Session:
        def get(self, url, **kwargs):
            if "_ignition" in url:
                raise requests.exceptions.Timeout("slow WAF")
            return _Resp(404, "")

        def request(self, method, url, **kwargs):
            return _Resp(500, "Whoops! There was an error.")

        def close(self):
            pass

    monkeypatch.setattr(laravelCheck.requests, "Session", Session)
    result = laravelCheck.scan_single_target("https://example.com")
    assert result["status"] == "WARNING"


def _verify_error(code):
    error = ssl.SSLCertVerificationError(1, "certificate verify failed")
    error.verify_code, error.verify_message = code, "reason"
    return error


def test_mismatched_certificate_still_reports_expiry():
    good = mock.MagicMock()
    good.wrap_socket.return_value.__enter__.return_value.getpeercert.return_value = {"notAfter": "Jan  1 00:00:00 2000 GMT"}
    strict = mock.MagicMock()
    strict.wrap_socket.side_effect = _verify_error(62)
    contexts = iter([strict, good])
    with mock.patch("ssl.create_default_context", side_effect=lambda: next(contexts)), \
            mock.patch("socket.create_connection"):
        result = certifExpired.cek_ssl_expiry("example.com")

    assert result["Status"] == "EXPIRED"
    assert result["Expired Date"] == "01-01-2000"
    assert "Hostname Mismatch" in result["Detail"]


def test_hostname_check_is_info_when_name_could_not_be_checked():
    context = mock.MagicMock()
    context.wrap_socket.side_effect = _verify_error(18)
    with mock.patch("ssl.create_default_context", return_value=context), mock.patch("socket.create_connection"):
        result = sslHostnameMismatch.check_ssl_hostname_mismatch("example.com")
    assert result["Status"] == "INFO"


def test_certificate_modules_share_one_handshake_per_batch(monkeypatch):
    handshakes = []
    monkeypatch.setattr("backend.utils.tls_probe._handshake",
                        lambda host, port: handshakes.append(host) or mock.MagicMock(error=None, verify_code=None, cert=None))
    parallel.set_batch_memo(parallel.BatchMemo())
    try:
        certifExpired.cek_ssl_expiry("example.com")
        sslHostnameMismatch.check_ssl_hostname_mismatch("example.com")
    finally:
        parallel.set_batch_memo(None)
    assert handshakes == ["example.com"]


# --- Shared fetch -----------------------------------------------------------

class _StreamResponse:
    def __init__(self, body: bytes, set_cookies=()):
        self.status_code, self.reason, self.url = 200, "OK", "https://example.com/"
        self.history, self.encoding, self.closed = [], "utf-8", False
        self.headers = CaseInsensitiveDict({"Content-Type": "text/html"})
        self._body = body
        msg = mock.MagicMock()
        msg.get_all.return_value = list(set_cookies)
        self.raw = mock.MagicMock(_original_response=mock.MagicMock(msg=msg))
        self.read_bytes = 0

    def iter_content(self, chunk_size=1):
        for start in range(0, len(self._body), chunk_size):
            chunk = self._body[start:start + chunk_size]
            self.read_bytes += len(chunk)
            yield chunk

    def close(self):
        self.closed = True


def test_fetch_reads_only_the_head_of_the_body_and_closes(monkeypatch):
    response = _StreamResponse(b"x" * 1_000_000, set_cookies=["a=1; Secure", "b=2"])
    monkeypatch.setattr(http_fetch.requests, "get", lambda url, **kwargs: response)

    page = http_fetch.fetch_page("https://example.com")

    assert len(page.text) == http_fetch.BODY_HEAD_BYTES
    assert response.read_bytes < 30_000
    assert response.closed
    assert page.set_cookies == ("a=1; Secure", "b=2")


def test_fetch_is_shared_within_a_batch(monkeypatch):
    calls = []
    monkeypatch.setattr(http_fetch.requests, "get",
                        lambda url, **kwargs: calls.append(url) or _StreamResponse(b"ok"))
    parallel.set_batch_memo(parallel.BatchMemo())
    try:
        hstsChecker.check_hsts("https://example.com")
        headerCheck._check_single_target("https://example.com")
        cookieSecure.check_cookie_security("https://example.com")
    finally:
        parallel.set_batch_memo(None)
    assert calls == ["https://example.com"]


# --- Port probe -------------------------------------------------------------

def test_ports_are_probed_at_the_same_time(monkeypatch):
    def slow_timeout(host, port, timeout):
        time.sleep(0.3)
        return False, None, "connect timed out", False

    monkeypatch.setattr(target_resolver, "_connect_once", slow_timeout)
    start = time.monotonic()
    probe = target_resolver.probe_host_ports("blackhole.example.com")
    assert time.monotonic() - start < 0.55
    assert probe.is_reachable is False


# --- Report -----------------------------------------------------------------

def test_report_keeps_truncated_sheet_names_unique_and_flattens_lists():
    used: set[str] = set()
    first = ScanService._sheet_name("B" * 40, used)
    second = ScanService._sheet_name("B" * 40, used)
    assert len(first) == len(second) == 31
    assert first != second
    assert scan_service_module._safe_cell(["X-Frame-Options", "CSP"]) == "X-Frame-Options, CSP"


def test_report_is_written_without_pandas():
    service = ScanService(store=InMemoryScanStore())
    job = ScanJob(targets=["example.com"], modules=["PHP Version Disclosure"])
    job.results["PHP Version Disclosure"] = [ModuleResult.from_legacy(
        "PHP Version Disclosure", {"URL": "https://example.com", "status": "DISCLOSURE", "details": "PHP 7.4"},
    )]
    service.store.save(job)
    import io
    workbook = load_workbook(io.BytesIO(service.build_xlsx_report(job.scan_id)))
    assert workbook.sheetnames == ["summary", "PHP Version Disclosure"]
    assert [c.value for c in workbook["summary"][2]] == ["PHP Version Disclosure", 1]
