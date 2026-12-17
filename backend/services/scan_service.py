from __future__ import annotations

import concurrent.futures
from dataclasses import dataclass
from io import BytesIO

from openpyxl import Workbook
from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
from openpyxl.styles import Font, PatternFill

from backend.models.scan_models import (
	INFORMATIONAL_MODULES,
	ModuleError,
	ModuleResult,
	ResultStatus,
	ScanJob,
	ScanJobStatus,
	ScanOptions,
	SkippedTarget,
	TARGET_BATCH_SIZE,
	TRUE_POSITIVE_STATUSES,
	utc_now,
)
from backend.schemas.scan_schemas import ScanCreateRequest, ScanStatusResponse, ScanSummaryResponse, merge_domain_status, normalize_target_domain
from backend.utils.report_columns import (
	GENERIC_COLUMNS,
	HTTP_CODE_COLUMNS,
	MODULE_COLUMNS,
	ROW_NUMBER_HEADER,
	code_fill_bucket,
	resolve_cell,
)
from backend.utils.scanner_engine import iter_scanning_engine_results
from backend.utils.target_resolver import (
	UnsafeTargetError,
	explicit_port,
	partition_by_reachability,
	private_targets_allowed,
	probe_targets,
	resolve_targets,
	validate_target_safety,
)


_STORE_TTL_SECONDS = 4 * 3600  # 4 hours

# TCP connects are cheap (no TLS, no body), so the pre-flight runs far wider
# than job parallelism, which governs the expensive HTTP modules.
_PORT_PROBE_THREADS = 50

# Light tints of the UI's code colors, with dark text so they stay readable on
# Excel's white background. Built once: every tinted cell shares these objects.
_CODE_CELL_STYLES: dict[str, tuple[PatternFill, Font]] = {
	"ok": (PatternFill(start_color="FFD1FAE5", end_color="FFD1FAE5", fill_type="solid"), Font(color="FF065F46", bold=True)),
	"error": (PatternFill(start_color="FFFEF3C7", end_color="FFFEF3C7", fill_type="solid"), Font(color="FF92400E", bold=True)),
	"none": (PatternFill(start_color="FFE2E8F0", end_color="FFE2E8F0", fill_type="solid"), Font(color="FF475569", bold=True)),
}

_EXCEL_SHEET_NAME_LIMIT = 31


def _empty_counts() -> dict[str, int]:
	return {"secure": 0, "warning": 0, "insecure": 0, "error": 0, "info": 0}


def _safe_cell(value: object) -> object:
	"""Scanned servers control much of this text: keep it from breaking or scripting the sheet."""
	if isinstance(value, (list, tuple, set)):
		value = ", ".join(str(item) for item in value)
	elif isinstance(value, dict):
		value = str(value)
	if not isinstance(value, str):
		return value
	value = ILLEGAL_CHARACTERS_RE.sub("", value)
	return f"'{value}" if value.startswith("=") else value


def _target_key(target: str) -> str:
	"""Duplicate check for submitted targets: same text ignoring case and a trailing slash."""
	return target.strip().lower().rstrip("/")


class InMemoryScanStore:
	"""Simple in-memory store for scan jobs. No database required."""

	def __init__(self) -> None:
		self._jobs: dict[str, ScanJob] = {}

	def _evict_expired(self, ttl_seconds: int = _STORE_TTL_SECONDS) -> None:
		cutoff = utc_now().timestamp() - ttl_seconds
		# Snapshot: other request and scan threads add jobs while we iterate.
		# Queued and running jobs are never evicted: a job waiting hours for a
		# scan slot has an old updated_at but is still owed a run.
		expired = [
			scan_id for scan_id, job in list(self._jobs.items())
			if not job.is_active and job.updated_at.timestamp() < cutoff
		]
		for scan_id in expired:
			self._jobs.pop(scan_id, None)

	def save(self, job: ScanJob) -> None:
		self._evict_expired()
		self._jobs[job.scan_id] = job

	def get(self, scan_id: str) -> ScanJob | None:
		self._evict_expired()
		return self._jobs.get(scan_id)


@dataclass(slots=True)
class ScanService:
	store: InMemoryScanStore

	def create_job(self, request: ScanCreateRequest) -> ScanJob:
		request.validate()

		# Duplicates are dropped, keeping first-seen order: a repeated module
		# would run once but count twice toward progress, and a repeated
		# target would be scanned and reported twice.
		clean_targets: list[str] = []
		seen_targets: set[str] = set()
		for item in request.targets:
			target = (item or "").strip()
			if not target or _target_key(target) in seen_targets:
				continue
			seen_targets.add(_target_key(target))
			clean_targets.append(target)
		if not clean_targets:
			raise ValueError("targets must not be empty")

		clean_modules = list(dict.fromkeys(item for item in request.modules if item))
		if not clean_modules:
			raise ValueError("modules must not be empty")

		options = request.options if isinstance(request.options, ScanOptions) else ScanOptions()

		valid_targets, skipped = self._validate_targets(
			clean_targets,
			allow_private=private_targets_allowed(),
			workers=max(1, options.parallelism),
		)

		if not valid_targets:
			skipped_summary = "; ".join(f"{s.target}: {s.reason}" for s in skipped)
			raise ValueError(f"no valid targets remaining after validation — skipped: {skipped_summary}")

		total_batches = max(1, -(-len(valid_targets) // TARGET_BATCH_SIZE))
		job = ScanJob(
			targets=valid_targets,
			modules=clean_modules,
			options=options,
			skipped_targets=skipped,
			total_batches=total_batches,
		)
		self.store.save(job)
		return job

	def _validate_targets(self, targets: list[str], allow_private: bool, workers: int = 10) -> tuple[list[str], list[SkippedTarget]]:
		if not targets:
			return [], []

		def check(target: str) -> None:
			port = explicit_port(target)
			if port is not None:
				raise UnsafeTargetError(
					f"explicit port {port} is not supported; scans use ports 443 and 80 — remove the port"
				)
			validate_target_safety(target, allow_private)

		results: list[tuple[str, str | None]] = [(t, None) for t in targets]
		with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
			futures = {executor.submit(check, target): index for index, target in enumerate(targets)}
			for future in concurrent.futures.as_completed(futures):
				index = futures[future]
				try:
					future.result()
				except UnsafeTargetError as exc:
					results[index] = (targets[index], str(exc))

		valid_targets: list[str] = []
		skipped: list[SkippedTarget] = []
		for target, error in results:
			if error is None:
				valid_targets.append(target)
			else:
				skipped.append(SkippedTarget(target=target, reason=error))

		return valid_targets, skipped

	def cancel(self, scan_id: str) -> ScanJob:
		"""
		Ask a queued or running scan to stop. A queued scan never starts; a
		running one stops after the requests already in flight, keeping the
		results gathered so far.
		"""
		job = self.require_job(scan_id)
		job.cancel_event.set()
		with job.lock:
			if job.status == ScanJobStatus.PENDING:
				job.status = ScanJobStatus.FAILED
				job.errors.append(ModuleError(module="engine", message="scan cancelled"))
				job.finished_at = utc_now()
				job.touch()
		self.store.save(job)
		return job

	def run_scan(self, scan_id: str) -> ScanJob:
		job = self.require_job(scan_id)
		if job.cancel_event.is_set():
			return job
		with job.lock:
			job.status = ScanJobStatus.RUNNING
			job.started_at = utc_now()
			job.finished_at = None
			job.touch()
		self.store.save(job)

		try:
			# Targets are scanned in batches so a list larger than one batch is
			# still accepted. Pre-flight runs per batch rather than once up
			# front, so the first batch starts scanning without waiting on DNS
			# for the whole list.
			for start in range(0, len(job.targets), TARGET_BATCH_SIZE):
				if job.cancel_event.is_set():
					break
				batch = job.targets[start:start + TARGET_BATCH_SIZE]
				job.modules_done_this_batch = 0
				self._run_batch(job, batch)
				with job.lock:
					job.completed_batches += 1
					job.modules_done_this_batch = 0
					job.touch()
				self.store.save(job)

			with job.lock:
				if job.cancel_event.is_set():
					job.errors.append(ModuleError(module="engine", message="scan cancelled"))
				job.status = self._final_status(job)

		except Exception as exc:
			with job.lock:
				job.errors.append(ModuleError(module="engine", message=str(exc)[:200]))
				job.status = self._final_status(job)
		finally:
			with job.lock:
				job.finished_at = utc_now()
				job.touch()
			self.store.save(job)

		return job

	@staticmethod
	def _final_status(job: ScanJob) -> ScanJobStatus:
		"""
		DONE when nothing failed; PARTIAL when something failed but rows exist;
		FAILED when something failed and there is not a single row. "Rows exist"
		means real rows: a failed module leaves an empty list under its key,
		which must not count.
		"""
		if not job.errors:
			return ScanJobStatus.DONE
		return ScanJobStatus.PARTIAL if job.has_rows else ScanJobStatus.FAILED

	def _run_batch(self, job: ScanJob, batch: list[str]) -> None:
		"""
		Scan one batch of targets, merging its output into the job.

		Results, counts and errors accumulate across batches, so every write
		here merges rather than assigns; assigning would discard earlier
		batches. Each batch gets its own `timeout_seconds` budget.
		"""
		# TCP pre-flight before any HTTP work. Hosts that silently drop packets
		# otherwise cost a full connect timeout per scheme per module, which is
		# what pushes large subdomain lists (often inflated by wildcard DNS)
		# past the job deadline. A TCP connect needs no TLS handshake, so it can
		# run at much higher concurrency than the scan modules themselves.
		probes = probe_targets(batch, max_threads=_PORT_PROBE_THREADS)
		reachable, unreachable = partition_by_reachability(batch, probes)

		if unreachable:
			with job.lock:
				for target, reason in unreachable:
					job.skipped_targets.append(SkippedTarget(target=target, reason=reason))
				job.touch()
			self.store.save(job)

		# Nothing reachable in this batch is not fatal for the scan; later
		# batches may still have live hosts.
		if not reachable or job.cancel_event.is_set():
			return

		resolved_targets = resolve_targets(
			reachable,
			max_threads=max(1, job.options.parallelism),
			probes=probes,
		)

		for module_name, payload, err in iter_scanning_engine_results(
			resolved_targets,
			job.modules,
			timeout=job.options.timeout_seconds,
			parallelism=max(1, job.options.parallelism),
			cancel_event=job.cancel_event,
		):
			if err is not None:
				with job.lock:
					job.modules_done_this_batch += 1
					# setdefault, not assignment: a module failing in this batch
					# must not erase rows it returned in an earlier one.
					job.results.setdefault(module_name, [])
					# Counted per target, like the rows of a module that ran:
					# every target of this batch went without a result.
					job.counts.setdefault(module_name, _empty_counts())["error"] += len(resolved_targets)
					job.errors.append(ModuleError(module=module_name, message=str(err)[:200]))
					job.touch()
				self.store.save(job)
				continue

			normalized, module_errors, module_counts = self._normalize_module_output(module_name, payload)
			with job.lock:
				job.modules_done_this_batch += 1
				job.results.setdefault(module_name, []).extend(normalized)
				counts = job.counts.setdefault(module_name, _empty_counts())
				for status_name, value in module_counts.items():
					counts[status_name] = counts.get(status_name, 0) + value
				job.errors.extend(module_errors)
				if module_name not in INFORMATIONAL_MODULES:
					for item in normalized:
						if item.status not in TRUE_POSITIVE_STATUSES:
							continue
						domain = normalize_target_domain(item.target)
						if domain:
							current = job.domain_worst.get(domain, ResultStatus.INFO)
							job.domain_worst[domain] = merge_domain_status(current, item.status)
				job.touch()
			self.store.save(job)

	def get_status(self, scan_id: str, include_results: bool = True) -> ScanStatusResponse:
		job = self.require_job(scan_id)
		with job.lock:
			return ScanStatusResponse.from_job(job, include_results=include_results)

	def get_summary(self, scan_id: str) -> ScanSummaryResponse:
		job = self.require_job(scan_id)
		with job.lock:
			return ScanSummaryResponse.from_job(job)

	def build_xlsx_report(self, scan_id: str) -> bytes:
		job = self.require_job(scan_id)
		with job.lock:
			modules = list(job.modules)
			results = {name: list(items) for name, items in job.results.items()}

		workbook = Workbook()
		summary = workbook.active
		summary.title = "summary"
		summary.append(["module", "count"])
		for module_name in modules:
			summary.append([module_name, len(results.get(module_name, []))])

		used_sheet_names = {"summary"}
		for module_name in modules:
			module_items = results.get(module_name, [])
			sheet_name = self._sheet_name(module_name, used_sheet_names)
			spec = MODULE_COLUMNS.get(module_name)

			if spec is None:
				headers = list(GENERIC_COLUMNS)
				rows = [self._generic_row(item) for item in module_items]
			else:
				headers = [header for header, _ in spec]
				rows = [self._spec_row(item, spec, index) for index, item in enumerate(module_items, start=1)]

			# Headers are written even when a module returned no rows.
			sheet = workbook.create_sheet(sheet_name)
			sheet.append(headers)
			for row in rows:
				sheet.append([row.get(header) for header in headers])

			code_columns = HTTP_CODE_COLUMNS.get(module_name)
			if code_columns:
				self._fill_code_cells(sheet, headers, rows, code_columns)

		bio = BytesIO()
		workbook.save(bio)
		return bio.getvalue()

	@staticmethod
	def _sheet_name(module_name: str, used: set[str]) -> str:
		"""Excel caps sheet names at 31 characters; keep truncated names unique."""
		base = (module_name or "results")[:_EXCEL_SHEET_NAME_LIMIT]
		name, counter = base, 2
		while name.lower() in {u.lower() for u in used}:
			suffix = f" ({counter})"
			name = f"{base[:_EXCEL_SHEET_NAME_LIMIT - len(suffix)]}{suffix}"
			counter += 1
		used.add(name)
		return name

	def _generic_row(self, item: ModuleResult) -> dict[str, object]:
		return {
			"module": item.module,
			"target": _safe_cell(item.target),
			"status": item.status.value,
			"details": _safe_cell(item.details),
			"vuln_name": _safe_cell(item.vuln_name),
		}

	def _spec_row(
		self,
		item: ModuleResult,
		spec: tuple[tuple[str, tuple[str, ...]], ...],
		row_number: int,
	) -> dict[str, object]:
		row: dict[str, object] = {}
		for header, keys in spec:
			if header == ROW_NUMBER_HEADER and not keys:
				row[header] = row_number
				continue
			value = resolve_cell(item.raw, keys)
			row[header] = "N/A" if value is None else _safe_cell(value)
		return row

	def _fill_code_cells(
		self,
		worksheet: object,
		headers: list[str],
		rows: list[dict[str, object]],
		code_columns: frozenset[str],
	) -> None:
		"""Tint HTTP code cells to match the UI (light tints, dark text, for a white sheet)."""
		for header in code_columns:
			if header not in headers:
				continue
			column_index = headers.index(header) + 1
			for offset, row in enumerate(rows):
				style = _CODE_CELL_STYLES.get(code_fill_bucket(row.get(header)))
				if style is None:
					continue
				fill, font = style
				# +2: row 1 is the header, and enumerate starts at 0.
				cell = worksheet.cell(row=offset + 2, column=column_index)
				cell.fill = fill
				cell.font = font

	def require_job(self, scan_id: str) -> ScanJob:
		job = self.store.get(scan_id)
		if not job:
			raise KeyError(f"scan_id not found: {scan_id}")
		return job

	def _normalize_module_output(
		self,
		module_name: str,
		payload: object,
	) -> tuple[list[ModuleResult], list[ModuleError], dict[str, int]]:
		all_results: list[ModuleResult] = []
		errors: list[ModuleError] = []

		if payload is None:
			errors.append(ModuleError(module=module_name, message="module returned no payload"))
			return [], errors, _empty_counts()

		if isinstance(payload, list):
			for item in payload:
				if isinstance(item, dict):
					all_results.append(ModuleResult.from_legacy(module_name, item))
				elif item is not None:
					errors.append(ModuleError(module=module_name, message="unsupported list item", target=str(item)))

		elif isinstance(payload, dict):
			all_results.append(ModuleResult.from_legacy(module_name, payload))

		else:
			errors.append(ModuleError(module=module_name, message="unsupported payload type", target=str(type(payload))))

		counts = _empty_counts()
		for r in all_results:
			counts[r.status.value] = counts.get(r.status.value, 0) + 1

		# Every scanned target stays visible, regardless of outcome. The domain
		# verdict is kept honest separately (see _run_batch): only true-positive
		# rows feed domain_worst, so a secure or errored target cannot change a
		# domain's overall status.
		return all_results, errors, counts
