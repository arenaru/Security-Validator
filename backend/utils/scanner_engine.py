import concurrent.futures
import contextvars
import threading
import time

# Service entry points. They are looked up via globals() when a batch runs
# (see _module_jobs), so tests can monkeypatch them; pyflakes sees them as unused.
# noqa: F401 below for that reason.
from backend.services.certifExpired import run_ssl_scan  # noqa: F401
from backend.services.hstsChecker import run_hsts_scan  # noqa: F401
from backend.services.headerCheck import check_security_headers  # noqa: F401
from backend.services.ipCountry import run_ip_country_scan  # noqa: F401
from backend.services.laravelCheck import run_laravel_scan  # noqa: F401
from backend.services.nodeDebug import run_node_scan  # noqa: F401
from backend.services.tlsScanner import run_tls_scan  # noqa: F401
from backend.services.phpVersion import run_php_scan  # noqa: F401
from backend.services.cookieSecure import run_cookie_scan  # noqa: F401
from backend.services.cookieHttpOnly import run_cookie_httponly_scan  # noqa: F401
from backend.services.sslHostnameMismatch import run_ssl_hostname_mismatch_scan  # noqa: F401
from backend.services.responseCode import run_response_code_scan  # noqa: F401
from backend.utils.parallel import BatchMemo, set_batch_memo, set_stop_event

_TLS_MODULE_NAMES = ("SSLv3 Detection", "TLS 1.0 Detection", "TLS 1.1 Detection")
_TLS_COMBINED_KEY = "__TLS_COMBINED__"

# How often the wait loop wakes to check for cancellation.
_POLL_SECONDS = 0.5


class ScanCancelledError(RuntimeError):
    """The scan was cancelled while this module was still running."""


def _module_jobs(selected_scans):
    """(key, callable) for every module to run. Looked up at call time so tests can monkeypatch."""
    g = globals()
    simple = (
        ("SSL Certificate Check", "run_ssl_scan"),
        ("SSL Certificate Hostname Mismatch", "run_ssl_hostname_mismatch_scan"),
        ("HSTS Security Check", "run_hsts_scan"),
        ("Security Headers Check", "check_security_headers"),
        ("Cookie Secure Flag", "run_cookie_scan"),
        ("Cookie HttpOnly Flag", "run_cookie_httponly_scan"),
        ("Response Code Check", "run_response_code_scan"),
        ("Laravel Debug Mode", "run_laravel_scan"),
        ("Node.js Debug Mode", "run_node_scan"),
        ("PHP Version Disclosure", "run_php_scan"),
        ("IP Country Lookup", "run_ip_country_scan"),
    )
    jobs = []
    for module_name, function_name in simple[:2]:
        if module_name in selected_scans:
            jobs.append((module_name, g[function_name]))
    # One nmap run per target covers all three protocol modules.
    if any(m in selected_scans for m in _TLS_MODULE_NAMES):
        jobs.append((_TLS_COMBINED_KEY, g["run_tls_scan"]))
    for module_name, function_name in simple[2:]:
        if module_name in selected_scans:
            jobs.append((module_name, g[function_name]))
    return jobs


def iter_scanning_engine_results(targets_list, selected_scans, timeout=None, parallelism=20, cancel_event=None):
    """
    Run the selected modules in parallel and yield (scan_type, payload, error)
    for each module as it finishes. Every selected module is yielded exactly once.

    When ``timeout`` seconds pass, or ``cancel_event`` is set, modules still
    running yield an error instead of a payload. Their threads cannot be
    killed, but they are told to stop (see backend.utils.parallel), so they
    finish only the request in flight rather than their whole target list.
    """
    tls_requested = [m for m in _TLS_MODULE_NAMES if m in selected_scans]

    def module_names(key):
        return tls_requested if key == _TLS_COMBINED_KEY else [key]

    def emit(key, future):
        try:
            result = future.result()
        except Exception as exc:
            for name in module_names(key):
                yield name, None, exc
            return
        if key == _TLS_COMBINED_KEY:
            for name in tls_requested:
                yield name, result.get(name), None
        else:
            yield key, result, None

    jobs = _module_jobs(selected_scans)
    if not jobs:
        return

    module_stop = threading.Event()
    deadline = time.monotonic() + timeout if timeout else None
    # One worker per module: the default size follows the CPU count, which on a
    # small server left modules queued until the job timeout cancelled them.
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs))
    try:
        pending = {}
        batch_memo = BatchMemo()
        for key, func in jobs:
            context = contextvars.copy_context()
            context.run(set_stop_event, module_stop)
            context.run(set_batch_memo, batch_memo)
            pending[executor.submit(context.run, func, targets_list, parallelism)] = key

        stop_reason = None
        while pending:
            if cancel_event is not None and cancel_event.is_set():
                stop_reason = ScanCancelledError("scan cancelled")
                break
            wait_for = _POLL_SECONDS
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    stop_reason = TimeoutError(f"job timeout of {timeout}s exceeded")
                    break
                wait_for = min(wait_for, remaining)
            done, _ = concurrent.futures.wait(
                pending, timeout=wait_for, return_when=concurrent.futures.FIRST_COMPLETED
            )
            for future in done:
                yield from emit(pending.pop(future), future)

        if pending:
            module_stop.set()
            for future, key in pending.items():
                if future.done():
                    # Finished between the last wait and the deadline check.
                    yield from emit(key, future)
                else:
                    for name in module_names(key):
                        yield name, None, stop_reason
    finally:
        module_stop.set()
        executor.shutdown(wait=False, cancel_futures=True)
