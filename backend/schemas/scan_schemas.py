from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import urlparse

from backend.models.scan_models import (
    MAX_TARGETS_PER_SCAN,
    MODULE_NAMES,
    ModuleError,
    ModuleResult,
    Progress,
    ResultStatus,
    ScanJob,
    ScanJobStatus,
    ScanOptions,
    SkippedTarget,
    TARGET_BATCH_SIZE,
)


@dataclass(slots=True)
class ScanCreateRequest:
    targets: list[str]
    modules: list[str]
    options: ScanOptions = field(default_factory=ScanOptions)

    def validate(self) -> None:
        if not self.targets:
            raise ValueError("targets must not be empty")
        if len(self.targets) > MAX_TARGETS_PER_SCAN:
            raise ValueError(
                f"targets must not exceed {MAX_TARGETS_PER_SCAN} items "
                f"(scanned in batches of {TARGET_BATCH_SIZE})"
            )
        if not self.modules:
            raise ValueError("modules must not be empty")

        invalid_modules = [name for name in self.modules if name not in MODULE_NAMES]
        if invalid_modules:
            raise ValueError(f"unknown modules: {', '.join(invalid_modules)}")


@dataclass(slots=True)
class HealthResponse:
    status: str
    service: str
    version: str
    time: datetime
    dependencies: dict[str, str]


@dataclass(slots=True)
class ScanAcceptedResponse:
    scan_id: str
    status: ScanJobStatus
    created_at: datetime
    message: str = "Scan accepted"


@dataclass(slots=True)
class ScanStatusResponse:
    scan_id: str
    status: ScanJobStatus
    created_at: datetime
    updated_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    targets: list[str]
    modules: list[str]
    progress: Progress
    results: dict[str, list[ModuleResult]] | None
    errors: list[ModuleError]
    skipped_targets: list[SkippedTarget]

    @classmethod
    def from_job(cls, job: ScanJob, include_results: bool = True) -> "ScanStatusResponse":
        """
        Snapshot of the job. Collections are copied because the response is
        serialized after the caller releases job.lock, while the scan thread
        keeps appending to the originals.
        """
        return cls(
            scan_id=job.scan_id,
            status=job.status,
            created_at=job.created_at,
            updated_at=job.updated_at,
            started_at=job.started_at,
            finished_at=job.finished_at,
            targets=list(job.targets),
            modules=list(job.modules),
            progress=job.progress(),
            results={name: list(items) for name, items in job.results.items()} if include_results else None,
            errors=list(job.errors),
            skipped_targets=list(job.skipped_targets),
        )


@dataclass(slots=True)
class ModuleSummary:
    module: str
    count: int
    secure: int = 0
    warning: int = 0
    insecure: int = 0
    error: int = 0


@dataclass(slots=True)
class SummaryTotals:
    items: int
    secure: int
    warning: int
    insecure: int
    error: int


@dataclass(slots=True)
class ScanSummaryResponse:
    scan_id: str
    by_module: list[ModuleSummary]
    totals: SummaryTotals

    @classmethod
    def from_job(cls, job: ScanJob) -> "ScanSummaryResponse":
        by_module: list[ModuleSummary] = []
        totals = {"items": 0, "secure": 0, "warning": 0, "insecure": 0, "error": 0}

        for module_name in job.modules:
            c = job.counts.get(module_name, {"secure": 0, "warning": 0, "insecure": 0, "error": 0, "info": 0})
            total_count = sum(c.values())
            summary = ModuleSummary(
                module=module_name,
                count=total_count,
                secure=c.get("secure", 0),
                warning=c.get("warning", 0),
                insecure=c.get("insecure", 0),
                error=c.get("error", 0),
            )
            by_module.append(summary)

        for status in job.domain_worst.values():
            effective_status = ResultStatus.ERROR if status == ResultStatus.INFO else status
            totals["items"] += 1
            if effective_status == ResultStatus.SECURE:
                totals["secure"] += 1
            elif effective_status == ResultStatus.WARNING:
                totals["warning"] += 1
            elif effective_status == ResultStatus.INSECURE:
                totals["insecure"] += 1
            elif effective_status == ResultStatus.ERROR:
                totals["error"] += 1

        return cls(
            scan_id=job.scan_id,
            by_module=by_module,
            totals=SummaryTotals(**totals),
        )


@dataclass(slots=True)
class ErrorPayload:
    code: str
    message: str
    trace_id: str


@dataclass(slots=True)
class ErrorResponse:
    error: ErrorPayload


def normalize_target_domain(target: str) -> str:
    target = str(target or "").strip()
    if not target:
        return ""

    if target.startswith(("http://", "https://")):
        parsed = urlparse(target)
        target = parsed.netloc or parsed.path

    target = target.split("/")[0]
    if ":" in target:
        target = target.split(":")[0]

    return target.strip().lower()


def merge_domain_status(current: ResultStatus, next_status: ResultStatus) -> ResultStatus:
    priority = {
        ResultStatus.ERROR: 4,
        ResultStatus.INSECURE: 3,
        ResultStatus.WARNING: 2,
        ResultStatus.SECURE: 1,
        ResultStatus.INFO: 0,
    }
    return next_status if priority[next_status] > priority.get(current, 0) else current
