from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Any
from uuid import uuid4

from pydantic import Field


MODULE_NAMES: tuple[str, ...] = (
    "SSL Certificate Check",
    "SSL Certificate Hostname Mismatch",
    "SSLv3 Detection",
    "TLS 1.0 Detection",
    "TLS 1.1 Detection",
    "Response Code Check",
    "HSTS Security Check",
    "Security Headers Check",
    "Cookie Secure Flag",
    "Cookie HttpOnly Flag",
    "Laravel Debug Mode",
    "Node.js Debug Mode",
    "PHP Version Disclosure",
    "IP Country Lookup",
)

# Targets are scanned in batches of this size. Each batch gets its own
# pre-flight, resolve and module pass, and its own `timeout_seconds` budget.
TARGET_BATCH_SIZE = 200

# Absolute ceiling per scan (5 batches). Bounded because every ModuleResult
# retains its raw payload and the in-memory store keeps jobs for 4 hours.
MAX_TARGETS_PER_SCAN = 1000


class ScanJobStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    PARTIAL = "partial"


class ResultStatus(str, Enum):
    SECURE = "secure"
    WARNING = "warning"
    INSECURE = "insecure"
    ERROR = "error"
    INFO = "info"


TRUE_POSITIVE_STATUSES: frozenset = frozenset({ResultStatus.WARNING, ResultStatus.INSECURE})

# Modules that report reconnaissance data rather than vulnerabilities. All
# modules now keep every scanned target in their results; this set only governs
# domain_worst aggregation, excluding these modules so a healthy HTTP 200 or a
# country lookup cannot degrade a domain's overall verdict.
INFORMATIONAL_MODULES: frozenset = frozenset({
    "Response Code Check",
    "IP Country Lookup",
})


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def normalize_result_status(raw_status: str | None) -> ResultStatus:
    value = (raw_status or "").strip().lower()

    if value in {"valid", "safe", "secure", "ok"}:
        return ResultStatus.SECURE
    if value in {"warning", "warn", "invalid_status", "not found", "tls_error", "disclosure"}:
        return ResultStatus.WARNING
    # An expired certificate is broken for every client, not merely at risk.
    if value in {"insecure", "vulnerable", "critical", "expired"}:
        return ResultStatus.INSECURE
    if value in {"error", "failed", "dns_error", "timeout", "connection_error", "request_error"}:
        return ResultStatus.ERROR

    return ResultStatus.INFO


@dataclass(slots=True)
class ScanOptions:
    # Bounds are enforced when FastAPI parses a request body.
    timeout_seconds: Annotated[int, Field(ge=5, le=3600)] = 600
    parallelism: Annotated[int, Field(ge=1, le=32)] = 6


@dataclass(slots=True)
class Progress:
    completed_modules: int
    total_modules: int
    completed_batches: int = 0
    total_batches: int = 1

    @property
    def percent(self) -> float:
        if self.total_modules <= 0:
            return 0.0
        return round((self.completed_modules / self.total_modules) * 100, 2)


@dataclass(slots=True)
class ModuleResult:
    module: str
    target: str
    status: ResultStatus
    details: str
    vuln_name: str | None = None
    raw: dict[str, Any] | None = None

    @classmethod
    def from_legacy(cls, module: str, payload: dict[str, Any]) -> "ModuleResult":
        target = str(
            payload.get("URL")
            or payload.get("url")
            or payload.get("target")
            or payload.get("Target")
            or ""
        )
        raw_status = str(payload.get("Status") or payload.get("status") or payload.get("Category") or "")
        details = str(
            payload.get("Detail")
            or payload.get("details")
            or payload.get("Message")
            or payload.get("Error")
            or "-"
        )[:200]
        vuln_name = payload.get("vuln_name")

        return cls(
            module=module,
            target=target,
            status=normalize_result_status(raw_status),
            details=details,
            vuln_name=str(vuln_name) if vuln_name else None,
            raw=payload,
        )


@dataclass(slots=True)
class ModuleError:
    module: str
    message: str
    target: str | None = None


@dataclass(slots=True)
class SkippedTarget:
    target: str
    reason: str


@dataclass(slots=True)
class ScanJob:
    targets: list[str]
    modules: list[str]
    options: ScanOptions = field(default_factory=ScanOptions)
    scan_id: str = field(default_factory=lambda: str(uuid4()))
    status: ScanJobStatus = ScanJobStatus.PENDING
    created_at: datetime = field(default_factory=utc_now)
    updated_at: datetime = field(default_factory=utc_now)
    started_at: datetime | None = None
    finished_at: datetime | None = None
    results: dict[str, list[ModuleResult]] = field(default_factory=dict)
    errors: list[ModuleError] = field(default_factory=list)
    counts: dict[str, dict[str, int]] = field(default_factory=dict)
    domain_worst: dict[str, Any] = field(default_factory=dict)
    skipped_targets: list[SkippedTarget] = field(default_factory=list)
    total_batches: int = 1
    completed_batches: int = 0
    modules_done_this_batch: int = 0
    # The scan thread mutates results/errors while request threads serialize
    # them; every read and write of those collections holds this lock.
    lock: threading.RLock = field(default_factory=threading.RLock, repr=False, compare=False)
    cancel_event: threading.Event = field(default_factory=threading.Event, repr=False, compare=False)

    @property
    def is_active(self) -> bool:
        return self.status in (ScanJobStatus.PENDING, ScanJobStatus.RUNNING)

    @property
    def has_rows(self) -> bool:
        return any(self.results.values())

    def progress(self) -> Progress:
        # Counted explicitly rather than derived from len(results): once batch 1
        # has populated every module key, that count would pin at 100% while
        # later batches are still running.
        per_batch = max(len(self.modules), 1)
        total = per_batch * max(self.total_batches, 1)
        completed = min(self.completed_batches * per_batch + self.modules_done_this_batch, total)
        return Progress(
            completed_modules=completed,
            total_modules=total,
            completed_batches=self.completed_batches,
            total_batches=max(self.total_batches, 1),
        )

    def touch(self) -> None:
        self.updated_at = utc_now()
