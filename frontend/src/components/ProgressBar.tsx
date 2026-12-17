import { useEffect, useState } from 'react'
import { Loader2, RotateCcw } from 'lucide-react'
import type { Progress, ScanStatus } from '../types'
import { StatusDot } from './StatusDot'

interface ProgressBarProps {
  progress: Progress
  status: ScanStatus
  scanId?: string
  onReset?: () => void
}

const STATUS_LABEL: Record<ScanStatus, string> = {
  pending: 'Dalam antrean',
  running: 'Memindai',
  done: 'Selesai',
  partial: 'Selesai sebagian',
  failed: 'Gagal',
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
  onReset,
}: ProgressBarProps) {
  const percent = Math.min(100, Math.max(0, progress.percent))
  const isFinished = status === 'done' || status === 'partial' || status === 'failed'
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
          <span className="inline-flex items-center gap-2 font-medium text-fg">
            {status === 'running' ? (
              <Loader2 size={14} className="animate-spin text-accent" aria-hidden="true" />
            ) : (
              <StatusDot status={status} />
            )}
            {STATUS_LABEL[status]}
          </span>

          <span className="text-fg-2 tabular-nums">
            {progress.completedModules} dari {progress.totalModules} modul
          </span>

          {progress.totalBatches > 1 && (
            <span className="text-fg-2 tabular-nums">
              Batch {Math.min(progress.completedBatches + 1, progress.totalBatches)} dari {progress.totalBatches}
            </span>
          )}

          {scanId && <span className="font-mono text-xs text-fg-3">#{scanId.slice(0, 8)}</span>}
        </div>

        <div className="flex items-center gap-4 shrink-0">
          <span className="font-mono text-xs text-fg-3 tabular-nums" title="Waktu berjalan">
            {formatTime(elapsedSeconds)}
          </span>
          <span className="font-mono text-sm font-medium text-fg tabular-nums w-10 text-right">
            {Math.round(percent)}%
          </span>
          {onReset && isFinished && (
            <button type="button" onClick={onReset} className="btn-link" title="Reset dan lakukan pengujian baru">
              <RotateCcw size={14} aria-hidden="true" />
              Scan baru
            </button>
          )}
        </div>
      </div>

      <div className="h-1 overflow-hidden rounded-full bg-ink-800">
        <div
          className={`h-full w-full origin-left rounded-full transition-transform duration-300 ease-out ${FILL_CLASS[status]}`}
          style={{ transform: `scaleX(${percent / 100})` }}
        />
      </div>
    </section>
  )
}
