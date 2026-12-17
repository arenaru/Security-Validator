import { useState, useEffect } from 'react'
import {
  AlertTriangle,
  Download,
  Loader2,
  Printer,
  RotateCcw,
  Shield,
} from 'lucide-react'
import { ApiError, scanApi } from './api/client'
import { ScanForm } from './components/ScanForm'
import { ProgressBar } from './components/ProgressBar'
import { ResultsTable } from './components/ResultsTable'
import { StatusDot } from './components/StatusDot'
import { TargetOverview } from './components/TargetOverview'
import { PrintReport } from './components/PrintReport'
import { rovingKeyDown } from './utils/roving'
import type { ScanStatusResponse } from './types'

type ResultsView = 'target' | 'module'

const RESULTS_VIEWS: { id: ResultsView; label: string }[] = [
  { id: 'target', label: 'By target' },
  { id: 'module', label: 'By module' },
]

const STATUS_TITLE: Record<ScanStatusResponse['status'], string> = {
  pending: 'Queued',
  running: 'Scanning',
  done: 'Done',
  partial: 'Partially done',
  failed: 'Failed',
}

function App() {
  const [scanId, setScanId] = useState<string | null>(null)
  const [scanStatus, setScanStatus] = useState<ScanStatusResponse | null>(null)
  const [isLoading, setIsLoading] = useState(false)
  const [isDownloading, setIsDownloading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [connectionLost, setConnectionLost] = useState(false)
  const [resultsView, setResultsView] = useState<ResultsView>('target')

  const isScanning = scanStatus?.status === 'running' || scanStatus?.status === 'pending'
  const isFinished = scanStatus?.status === 'done' || scanStatus?.status === 'partial' || scanStatus?.status === 'failed'
  // The server only builds a report for scans that produced results
  const canDownload = scanStatus?.status === 'done' || scanStatus?.status === 'partial'

  // Long scans run in a background tab: show progress and the outcome in the tab title
  useEffect(() => {
    const base = 'SecVal'
    if (!scanStatus) {
      document.title = base
    } else if (scanStatus.status === 'pending' || scanStatus.status === 'running') {
      document.title = `${Math.round(scanStatus.progress.percent)}% · ${base}`
    } else {
      document.title = `${STATUS_TITLE[scanStatus.status]} · ${base}`
    }
  }, [scanStatus])

  // Poll scan status. Each request is scheduled only after the previous one
  // settles, and anything that resolves after cleanup is ignored. Polls ask
  // for progress only; full results are fetched when another module has
  // finished (so the table still fills in live) and once at the end.
  useEffect(() => {
    if (!scanId) return

    let cancelled = false
    let timer: ReturnType<typeof setTimeout>
    let resultsAt = ''

    const poll = async () => {
      try {
        let status = await scanApi.getScanStatus(scanId, { includeResults: false })
        if (cancelled) return
        const finished = status.status === 'done' || status.status === 'partial' || status.status === 'failed'
        const progressKey = `${status.progress.completedBatches}:${status.progress.completedModules}`
        if (finished || progressKey !== resultsAt) {
          status = await scanApi.getScanStatus(scanId, { includeResults: true })
          if (cancelled) return
          resultsAt = progressKey
          setScanStatus(status)
        } else {
          // Keep the results already on screen; only progress moved
          setScanStatus((previous) => ({ ...status, results: previous?.results ?? null }))
        }
        setConnectionLost(false)
        if (finished) return
      } catch (err) {
        if (cancelled) return
        console.error('Error polling scan status:', err)
        if (err instanceof ApiError && err.status === 404) {
          setError('Scan not found on the server (the server restarted or the results expired). Run the scan again.')
          setConnectionLost(false)
          setScanStatus((previous) => previous && { ...previous, status: 'failed' })
          return
        }
        setConnectionLost(true)
      }
      timer = setTimeout(poll, 1000)
    }

    timer = setTimeout(poll, 1000)

    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [scanId])

  const handleStartScan = async (targets: string[], modules: string[]) => {
    try {
      setIsLoading(true)
      setError(null)

      const response = await scanApi.createScan({
        targets,
        modules,
        options: {
          timeout_seconds: 600,
          parallelism: 6,
        },
      })

      setScanId(response.scanId)
      setScanStatus({
        scanId: response.scanId,
        status: response.status,
        createdAt: response.createdAt,
        updatedAt: response.createdAt,
        startedAt: null,
        finishedAt: null,
        targets,
        modules,
        progress: {
          completedModules: 0,
          totalModules: modules.length,
          percent: 0,
          completedBatches: 0,
          totalBatches: 1,
        },
        results: null,
        errors: [],
        skippedTargets: [],
      })
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to start the scan'
      setError(message)
      console.error('Error starting scan:', err)
    } finally {
      setIsLoading(false)
    }
  }

  const handleResetScan = () => {
    if (isScanning) {
      if (!window.confirm('A scan is still running. Stop it and start a new one? Results so far will be lost.')) {
        return
      }
      // Free the server slot; a failure here only means the scan finishes on its own
      if (scanId) {
        scanApi.cancelScan(scanId).catch((err) => console.error('Error cancelling scan:', err))
      }
    }
    setConnectionLost(false)
    setScanId(null)
    setScanStatus(null)
    setError(null)
  }

  const handleDownloadReport = async () => {
    if (!scanId) return
    try {
      setIsDownloading(true)
      const blob = await scanApi.downloadReport(scanId)
      const url = window.URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `SecVal_Scan_Report_${scanId.slice(0, 8)}.xlsx`
      document.body.appendChild(a)
      a.click()
      document.body.removeChild(a)
      window.URL.revokeObjectURL(url)
    } catch (err) {
      console.error('Error downloading report:', err)
      // The client error already carries the server's reason when there is one
      setError(err instanceof Error && err.message ? err.message : 'The Excel report could not be downloaded')
    } finally {
      setIsDownloading(false)
    }
  }

  const handlePrint = () => {
    window.print()
  }

  const hasResults = Boolean(scanStatus?.results && Object.keys(scanStatus.results).length > 0)

  return (
    <div className="min-h-screen flex flex-col bg-ink-900 text-fg font-sans print:bg-white print:text-black">
      <header className="h-14 border-b border-white/[0.08] bg-ink-900 sticky top-0 z-50 no-print">
        <div className="max-w-[96rem] mx-auto h-full px-4 sm:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <Shield size={18} className="text-fg-2 shrink-0" aria-hidden="true" />
            <h1 className="text-base font-medium text-fg">SecVal</h1>
          </div>

          <div className="flex items-center gap-2 no-print">
            {hasResults && (
              <>
                <button
                  type="button"
                  onClick={handlePrint}
                  className="btn-secondary"
                  title="Print or save the report as PDF"
                >
                  <Printer size={16} className="text-fg-2" aria-hidden="true" />
                  <span className="hidden sm:inline">Print / PDF</span>
                </button>

                <button
                  type="button"
                  onClick={handleDownloadReport}
                  disabled={isDownloading || !canDownload}
                  className="btn-primary h-10 sm:h-8 px-3 text-[13px]"
                  title="Download the full report as Excel (.xlsx)"
                >
                  {isDownloading ? (
                    <Loader2 size={16} className="animate-spin" aria-hidden="true" />
                  ) : (
                    <Download size={16} aria-hidden="true" />
                  )}
                  <span className="hidden sm:inline">{isDownloading ? 'Downloading' : 'Download Excel'}</span>
                </button>
              </>
            )}

            {/* The one place to start over; while a scan runs it also stops it (after a confirm) */}
            {(isFinished || isScanning) && (
              <button
                type="button"
                onClick={handleResetScan}
                className="btn-secondary"
                title={isScanning ? 'Stop this scan and start a new one' : 'Start a new scan'}
              >
                <RotateCcw size={16} className="text-fg-2" aria-hidden="true" />
                <span className="hidden sm:inline">New scan</span>
              </button>
            )}
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-[96rem] mx-auto px-4 sm:px-8 py-8 w-full space-y-6">
        {error && (
          <div role="alert" className="card px-4 py-3 flex items-start gap-3 text-[13px]">
            <AlertTriangle size={16} className="text-sev-insecure shrink-0 mt-0.5" aria-hidden="true" />
            <div className="space-y-0.5">
              <p className="font-medium text-fg">Error</p>
              <p className="text-fg-2">{error}</p>
            </div>
          </div>
        )}

        {connectionLost && (
          <div role="status" className="card px-4 py-3 flex items-center gap-3 text-[13px] text-fg-2">
            <Loader2 size={14} className="animate-spin text-sev-warning shrink-0" aria-hidden="true" />
            Lost connection to the server, retrying
          </div>
        )}

        <section className="no-print">
          <ScanForm
            onSubmit={handleStartScan}
            isLoading={isLoading}
            isScanning={isScanning}
            hasResults={hasResults}
            scanTargets={scanStatus?.targets}
            scanModuleCount={scanStatus?.modules.length}
          />
        </section>

        {scanStatus && (
          <section className="no-print">
            <ProgressBar
              progress={scanStatus.progress}
              status={scanStatus.status}
              scanId={scanStatus.scanId}
            />
          </section>
        )}

        {hasResults && scanStatus?.results && (
          <>
            <section className="space-y-4 pt-2 print:hidden">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h2 className="text-lg font-medium text-fg">Results</h2>
                <div className="inline-flex rounded-lg border border-white/[0.08] bg-ink-950 p-0.5" role="tablist" aria-label="Results view">
                  {RESULTS_VIEWS.map((view, index) => {
                    const isActive = resultsView === view.id
                    return (
                      <button
                        key={view.id}
                        id={`results-view-${view.id}`}
                        type="button"
                        role="tab"
                        aria-selected={isActive}
                        aria-controls="results-view-panel"
                        tabIndex={isActive ? 0 : -1}
                        onClick={() => setResultsView(view.id)}
                        onKeyDown={(event) => rovingKeyDown(event, RESULTS_VIEWS, index, (item) => setResultsView(item.id))}
                        className={`focus-ring h-9 sm:h-7 rounded-md px-3 text-[13px] transition-colors duration-150 ease-out ${
                          isActive ? 'bg-ink-800 text-fg' : 'text-fg-2 hover:text-fg'
                        }`}
                      >
                        {view.label}
                      </button>
                    )
                  })}
                </div>
              </div>
              <div id="results-view-panel" role="tabpanel" aria-labelledby={`results-view-${resultsView}`}>
                {resultsView === 'target' ? (
                  <TargetOverview results={scanStatus.results} />
                ) : (
                  <ResultsTable results={scanStatus.results} />
                )}
              </div>
            </section>
            <PrintReport results={scanStatus.results} scanId={scanStatus.scanId} />
          </>
        )}

        {scanStatus && (scanStatus.skippedTargets.length > 0 || scanStatus.errors.length > 0) && (
          <section className="grid gap-4 lg:grid-cols-2 no-print">
            {/* Targets dropped before scanning: invalid input, blocked network, or no open port */}
            {scanStatus.skippedTargets.length > 0 && (
              <IssueList
                title="Skipped targets"
                count={scanStatus.skippedTargets.length}
                items={[...scanStatus.skippedTargets]
                  // Same reasons sit together, so one fix covers a block of lines
                  .sort((a, b) => a.reason.localeCompare(b.reason))
                  .map((item) => ({ label: `${item.target}:`, text: item.reason, mono: true }))}
              />
            )}

            {/* Modules that crashed or timed out */}
            {scanStatus.errors.length > 0 && (
              <IssueList
                title="Modules with problems"
                count={scanStatus.errors.length}
                tone="warning"
                items={scanStatus.errors.map((err) => ({ label: `${err.module}:`, text: err.message }))}
              />
            )}
          </section>
        )}
      </main>

      <footer className="border-t border-white/[0.08] py-6 no-print">
        <div className="max-w-[96rem] mx-auto px-4 sm:px-8 flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-fg-3">
          <div>
            SecVal <span className="font-mono">v0.1.0</span>
          </div>
        </div>
      </footer>
    </div>
  )
}

interface IssueListProps {
  title: string
  count: number
  tone?: 'neutral' | 'warning'
  items: { label: string; text: string; mono?: boolean }[]
}

function IssueList({ title, count, tone = 'neutral', items }: IssueListProps) {
  return (
    <div className="card p-5 space-y-3">
      <h3 className="flex items-center gap-2 text-sm font-medium text-fg">
        <StatusDot status={tone === 'warning' ? 'warning' : 'error'} />
        {title}
        <span className="font-mono text-xs text-fg-3 tabular-nums">{count}</span>
      </h3>
      <ul className="divide-y divide-white/[0.06] rounded-lg border border-white/[0.08] bg-ink-950">
        {items.map((item, idx) => (
          <li key={`${item.label}-${idx}`} className="flex items-start gap-2 px-3 py-2 text-xs">
            <strong className={`shrink-0 font-medium text-fg ${item.mono ? 'font-mono' : ''}`}>{item.label}</strong>
            <span className="text-fg-2 break-words">{item.text}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

export default App
