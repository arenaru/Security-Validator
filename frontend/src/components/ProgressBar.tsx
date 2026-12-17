import { useEffect, useState } from 'react'
import { Loader2 } from 'lucide-react'
import type { Progress, ScanStatus } from '../types'
import { StatusDot } from './StatusDot'
import { plural } from '../utils/plural'

interface ProgressBarProps {
  progress: Progress
  status: ScanStatus
  scanId?: string
}

const STATUS_LABEL: Record<ScanStatus, string> = {
  pending: 'Queued',
  running: 'Scanning',
  done: 'Done',
  partial: 'Partially done',
  failed: 'Failed',
}

// The fill stays neutral-accent while work is in flight; only a finished scan takes a semantic color
const FILL_CLASS: Record<ScanStatus, string> = {
  pending: 'bg-fg-3',
  running: 'bg-accent',
  done: 'bg-sev-secure',
  partial: 'bg-sev-warning',
  failed: 'bg-sev-insecure',
}

function formatTime(seconds: number) {
  const mins = Math.floor(seconds / 60)
  const secs = seconds % 60
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`
}

export function ProgressBar({
  progress,
  status,
  scanId,
}: ProgressBarProps) {
  const percent = Math.min(100, Math.max(0, progress.percent))
  const isScanning = status === 'pending' || status === 'running'
  const [elapsedSeconds, setElapsedSeconds] = useState(0)

  // A new scan starts the clock from zero
  useEffect(() => {
    setElapsedSeconds(0)
  }, [scanId])

  // The clock ticks here, so only this card re-renders every second
  useEffect(() => {
    if (!isScanning) return
    const timer = setInterval(() => setElapsedSeconds((prev) => prev + 1), 1000)
    return () => clearInterval(timer)
  }, [isScanning])

  return (
    <section className="card px-5 py-4 space-y-3" aria-label="Scan progress">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center gap-x-4 gap-y-1 flex-wrap text-[13px]">
          {/* Announced when it changes, so screen-reader users hear the scan finish */}
          <span className="inline-flex items-center gap-2 font-medium text-fg" role="status" aria-live="polite">
            {status === 'running' ? (
              <Loader2 size={14} className="animate-spin text-accent" aria-hidden="true" />
            ) : (
              <StatusDot status={status} />
            )}
            {STATUS_LABEL[status]}
          </span>

          <span className="text-fg-2 tabular-nums">
            {progress.completedModules} of {plural(progress.totalModules, 'module')}
          </span>

          {progress.totalBatches > 1 && (
            <span className="text-fg-2 tabular-nums">
              Batch {Math.min(progress.completedBatches + 1, progress.totalBatches)} of {progress.totalBatches}
            </span>
          )}

          {scanId && <span className="font-mono text-xs text-fg-3">#{scanId.slice(0, 8)}</span>}
        </div>

        <div className="flex items-center gap-4 shrink-0">
          <span className="font-mono text-xs text-fg-3 tabular-nums" title="Elapsed time">
            {formatTime(elapsedSeconds)}
          </span>
          <span className="font-mono text-sm font-medium text-fg tabular-nums w-10 text-right">
            {Math.round(percent)}%
          </span>
        </div>
      </div>

      <div
        className="h-1 overflow-hidden rounded-full bg-ink-800"
        role="progressbar"
        aria-label="Scan progress"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(percent)}
        aria-valuetext={`${Math.round(percent)}%, ${STATUS_LABEL[status]}`}
      >
        <div
          className={`h-full w-full origin-left rounded-full transition-transform duration-300 ease-out ${FILL_CLASS[status]}`}
          style={{ transform: `scaleX(${percent / 100})` }}
        />
      </div>
    </section>
  )
}
