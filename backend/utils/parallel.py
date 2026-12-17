"""
Per-target parallelism shared by every scan module, with cooperative stop.

The engine runs each module in its own thread and sets a stop event when the
batch deadline passes or the scan is cancelled. Python threads cannot be
killed, so a module that is mid-request still finishes that request, but
``run_parallel`` stops handing out new targets once the event is set. Without
this, a timed-out module kept scanning its whole target list in the
background while the next batch (or the next scan) started on top of it.
"""
from __future__ import annotations

import concurrent.futures
import contextvars
import threading
from typing import Callable, Iterable, TypeVar

T = TypeVar("T")
R = TypeVar("R")

# Set by the engine for the thread that runs a module (via contextvars.copy_context),
# read here when the module fans out over its targets.
_STOP_EVENT: contextvars.ContextVar[threading.Event | None] = contextvars.ContextVar(
    "secval_module_stop", default=None
)


def set_stop_event(event: threading.Event | None) -> None:
    _STOP_EVENT.set(event)


def current_stop_event() -> threading.Event | None:
    return _STOP_EVENT.get()


def run_parallel(func: Callable[[T], R], items: Iterable[T], max_threads: int = 20) -> list[R | None]:
    """
    Apply ``func`` to every item on a thread pool and return results in input
    order. Items not yet started when the stop event is set are skipped and
    come back as ``None``; callers drop those. An exception raised by ``func``
    propagates, failing the module as before.
    """
    items = list(items)
    if not items:
        return []

    stop = current_stop_event()

    def guarded(item: T) -> R | None:
        if stop is not None and stop.is_set():
            return None
        return func(item)

    results: list[R | None] = [None] * len(items)
    workers = max(1, min(max_threads, len(items)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        # Each worker runs in a copy of the caller's context so engine-scoped
        # values (stop event, per-batch cache) reach the per-target threads.
        futures = {
            executor.submit(contextvars.copy_context().run, guarded, item): index
            for index, item in enumerate(items)
        }
        for future in concurrent.futures.as_completed(futures):
            results[futures[future]] = future.result()
    return results


def non_empty(targets: Iterable[str]) -> list[str]:
    """Targets with surrounding whitespace removed, blanks dropped."""
    return [t.strip() for t in targets if t and str(t).strip()]


# --- Per-batch memo -------------------------------------------------------
#
# Two modules sometimes need the same expensive fact about a target (the TLS
# certificate check and the hostname-mismatch check both need one handshake).
# The engine installs a fresh memo per batch; outside a batch (unit tests,
# direct calls) there is no memo and every call computes.

_BATCH_MEMO: contextvars.ContextVar["BatchMemo | None"] = contextvars.ContextVar("secval_batch_memo", default=None)


class BatchMemo:
    """Compute each key once per batch, even when two threads ask at the same time."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._futures: dict[object, concurrent.futures.Future] = {}

    def get(self, key: object, compute: Callable[[], R]) -> R:
        with self._lock:
            future = self._futures.get(key)
            owner = future is None
            if owner:
                future = concurrent.futures.Future()
                self._futures[key] = future
        if owner:
            try:
                future.set_result(compute())
            except BaseException as exc:
                future.set_exception(exc)
        return future.result()


def set_batch_memo(memo: BatchMemo | None) -> None:
    _BATCH_MEMO.set(memo)


def memoized(key: object, compute: Callable[[], R]) -> R:
    memo = _BATCH_MEMO.get()
    return compute() if memo is None else memo.get(key, compute)
