import type { ScanStatus } from '../types'

export const SCAN_STATUS_LABEL: Record<ScanStatus, string> = {
  pending: 'Queued',
  running: 'Scanning',
  done: 'Done',
  partial: 'Partially done',
  failed: 'Failed',
}

export function isScanActive(status: ScanStatus | undefined): boolean {
  return status === 'pending' || status === 'running'
}

export function isScanFinished(status: ScanStatus | undefined): boolean {
  return status === 'done' || status === 'partial' || status === 'failed'
}

/** 75 → "01:15" */
export function formatElapsed(seconds: number): string {
  const mins = Math.floor(seconds / 60)
  const secs = seconds % 60
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`
}
