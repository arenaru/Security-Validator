import { useState, useEffect, useRef, useCallback } from 'react'
import { AlertTriangle, Loader2, Menu, Shield } from 'lucide-react'
import { ApiError, scanApi } from './api/client'
import { ScanForm } from './components/ScanForm'
import { ModuleTable } from './components/ModuleTable'
import { IssueView } from './components/IssueView'
import { Sidebar, moduleView, type ResultsView } from './components/Sidebar'
import { StatusDot } from './components/StatusDot'
import { TargetOverview } from './components/TargetOverview'
import { sortModuleNames } from './utils/findings'
import { SCAN_STATUS_LABEL, isScanActive, isScanFinished } from './utils/scanStatus'
import type { ScanStatusResponse } from './types'

function App() {
  const [scanId, setScanId] = useState<string | null>(null)
  const [scanStatus, setScanStatus] = useState<ScanStatusResponse | null>(null)
  const [isLoading, setIsLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [connectionLost, setConnectionLost] = useState(false)
  // After a scan, results open by target, as they always have
  const [view, setView] = useState<ResultsView>('target')
  const [menuOpen, setMenuOpen] = useState(false)
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)
  // Wall-clock start and end of the scan, for the elapsed time in the sidebar
  const [startedAt, setStartedAt] = useState<number | null>(null)
  const [finishedAt, setFinishedAt] = useState<number | null>(null)

  const menuButtonRef = useRef<HTMLButtonElement>(null)
  const viewHeadingRef = useRef<HTMLHeadingElement>(null)
  const focusHeadingNext = useRef(false)

  const isScanning = isScanActive(scanStatus?.status)
  const isFinished = isScanFinished(scanStatus?.status)

  // Long scans run in a background tab: show progress and the outcome in the tab title
  useEffect(() => {
    const base = 'SecVal'
    if (!scanStatus) {
      document.title = base
    } else if (isScanActive(scanStatus.status)) {
      document.title = `${Math.round(scanStatus.progress.percent)}% · ${base}`
    } else {
      document.title = `${SCAN_STATUS_LABEL[scanStatus.status]} · ${base}`
    }
  }, [scanStatus])

  // The clock stops once, when the scan first reports a final state
  useEffect(() => {
    if (isFinished && startedAt && !finishedAt) setFinishedAt(Date.now())
  }, [isFinished, startedAt, finishedAt])

  // Poll scan status. Each request is scheduled only after the previous one
  // settles, and anything that resolves after cleanup is ignored. Polls ask
  // for progress only; full results are fetched when another module has
  // finished (so the views still fill in live) and once at the end.
  useEffect(() => {
    if (!scanId) return

    let cancelled = false
    let timer: ReturnType<typeof setTimeout>
    let resultsAt = ''

    const poll = async () => {
      try {
        let status = await scanApi.getScanStatus(scanId, { includeResults: false })
        if (cancelled) return
        const finished = isScanFinished(status.status)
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

  // A view picked in the sidebar moves focus to its heading, so keyboard and
  // screen-reader users land on what they asked for
  useEffect(() => {
    if (!focusHeadingNext.current) return
    focusHeadingNext.current = false
    viewHeadingRef.current?.focus()
  })

  const closeMenu = useCallback(() => {
    setMenuOpen(false)
    menuButtonRef.current?.focus()
  }, [])

  const handleSelectView = (next: ResultsView) => {
    setView(next)
    setMenuOpen(false)
    focusHeadingNext.current = true
  }

  const handleJump = (id: string) => {
    setMenuOpen(false)
    const target = document.getElementById(id)
    target?.scrollIntoView({ block: 'start' })
    target?.focus()
  }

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
      setView('target')
      setStartedAt(Date.now())
      setFinishedAt(null)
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
    setView('target')
    setStartedAt(null)
    setFinishedAt(null)
    setMenuOpen(false)
  }

  const results = scanStatus?.results ?? null
  const hasResults = Boolean(results && Object.keys(results).length > 0)
  const modules = scanStatus ? sortModuleNames(scanStatus.modules) : []
  // One module: no view switch, the page is that module's table
  const activeView: ResultsView = modules.length === 1 ? moduleView(modules[0]) : view
  const activeModule = activeView.startsWith('module:') ? activeView.slice('module:'.length) : null
  const viewTitle = activeModule ?? (activeView === 'issue' ? 'By issue' : 'By target')
  const percent = Math.round(Math.min(100, Math.max(0, scanStatus?.progress.percent ?? 0)))

  return (
    <div className="min-h-screen bg-ink-900 text-fg font-sans md:flex">
      <Sidebar
        scan={scanStatus}
        view={activeView}
        onSelectView={handleSelectView}
        onNewScan={handleResetScan}
        onJump={handleJump}
        connectionLost={connectionLost}
        startedAt={startedAt}
        finishedAt={finishedAt}
        open={menuOpen}
        onClose={closeMenu}
        collapsed={sidebarCollapsed}
        onToggleCollapsed={() => setSidebarCollapsed((value) => !value)}
      />
      {/* Tap-outside to close; keyboard users have Escape and the Close menu button */}
      {menuOpen && <div className="fixed inset-0 z-30 bg-black/60 md:hidden" onClick={closeMenu} aria-hidden="true" />}

      <div className="flex min-w-0 flex-1 flex-col">
        {/* Phones: menu button, name and a slim "this scan" bar */}
        <header className="sticky top-0 z-20 border-b border-white/[0.08] bg-ink-900 md:hidden">
          <div className="flex h-14 items-center gap-3 px-4">
            <button
              ref={menuButtonRef}
              type="button"
              onClick={() => setMenuOpen(true)}
              aria-label="Open menu"
              aria-expanded={menuOpen}
              aria-controls="scan-sidebar"
              className="focus-ring -ml-2 inline-flex h-10 w-10 items-center justify-center rounded-md text-fg-2 hover:text-fg"
            >
              <Menu size={18} aria-hidden="true" />
            </button>
            <Shield size={16} className="shrink-0 text-fg-2" aria-hidden="true" />
            <span className="text-base font-medium text-fg">SecVal</span>
            {scanStatus && (
              <span className="ml-auto inline-flex items-center gap-2 text-xs text-fg-2" aria-hidden="true">
                <StatusDot status={scanStatus.status} />
                {/* The narrowest phones keep the dot and percentage only */}
                <span className="hidden min-[360px]:inline">{SCAN_STATUS_LABEL[scanStatus.status]}</span>
                <span className="font-mono tabular-nums text-fg">{percent}%</span>
              </span>
            )}
          </div>
          {scanStatus && isScanning && (
            <div className="h-0.5 bg-ink-800" aria-hidden="true">
              <div className="h-full origin-left bg-accent transition-transform duration-300 ease-out motion-reduce:transition-none" style={{ transform: `scaleX(${percent / 100})` }} />
            </div>
          )}
        </header>

        <main className="mx-auto w-full max-w-[96rem] flex-1 space-y-6 px-4 py-8 sm:px-8">
          {/* Announced when it changes, so screen-reader users hear the scan finish */}
          <p className="sr-only" role="status" aria-live="polite">
            {scanStatus ? `Scan ${SCAN_STATUS_LABEL[scanStatus.status].toLowerCase()}` : ''}
          </p>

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
              <Loader2 size={14} className="animate-spin text-sev-warning shrink-0 motion-reduce:animate-none" aria-hidden="true" />
              Lost connection to the server, retrying
            </div>
          )}

          <section>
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
            <section aria-labelledby="view-heading" className="space-y-4">
              <h2 id="view-heading" ref={viewHeadingRef} tabIndex={-1} className="focus-ring rounded text-lg font-medium text-fg">
                {viewTitle}
              </h2>
              {!hasResults || !results ? (
                <div className="card flex items-center justify-center gap-3 p-8 text-[13px] text-fg-2">
                  {isScanning ? (
                    <>
                      <Loader2 size={14} className="animate-spin text-accent motion-reduce:animate-none" aria-hidden="true" />
                      Results appear here as each module finishes
                    </>
                  ) : (
                    'This scan has no results.'
                  )}
                </div>
              ) : activeModule ? (
                <ModuleTable key={activeModule} moduleName={activeModule} items={results[activeModule] ?? []} />
              ) : activeView === 'issue' ? (
                <IssueView results={results} />
              ) : (
                <TargetOverview results={results} />
              )}
            </section>
          )}

          {scanStatus && (scanStatus.skippedTargets.length > 0 || scanStatus.errors.length > 0) && (
            <section className="grid gap-4 lg:grid-cols-2">
              {/* Targets dropped before scanning: invalid input, blocked network, or no open port */}
              {scanStatus.skippedTargets.length > 0 && (
                <IssueList
                  id="skipped-targets"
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
                  id="module-errors"
                  title="Modules with problems"
                  count={scanStatus.errors.length}
                  tone="warning"
                  items={scanStatus.errors.map((err) => ({ label: `${err.module}:`, text: err.message }))}
                />
              )}
            </section>
          )}
        </main>
      </div>
    </div>
  )
}

interface IssueListProps {
  id: string
  title: string
  count: number
  tone?: 'neutral' | 'warning'
  items: { label: string; text: string; mono?: boolean }[]
}

function IssueList({ id, title, count, tone = 'neutral', items }: IssueListProps) {
  return (
    <div className="card p-5 space-y-3">
      <h3 id={id} tabIndex={-1} className="focus-ring flex scroll-mt-20 items-center gap-2 rounded text-sm font-medium text-fg">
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
