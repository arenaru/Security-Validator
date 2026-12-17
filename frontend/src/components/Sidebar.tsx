import { useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  Ban,
  Crosshair,
  Loader2,
  Lock,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  Search,
  Shield,
  X,
} from 'lucide-react'
import type { ModuleResult, ScanStatusResponse } from '../types'
import { MODULE_CATEGORIES } from '../types'
import { INFORMATIONAL_MODULES, SEVERITY_ORDER, sortModuleNames, summarizeTargets, type Severity } from '../utils/findings'
import { groupIssues } from '../utils/issues'
import { plural } from '../utils/plural'
import { SCAN_STATUS_LABEL, formatElapsed, isScanActive } from '../utils/scanStatus'
import { StatusDot } from './StatusDot'

export type ResultsView = 'target' | 'issue' | `module:${string}`

export const moduleView = (name: string): ResultsView => `module:${name}`

/** Sidebar labels; the full module name stays in the tooltip and the page heading. */
const SHORT_NAME: Record<string, string> = {
  'SSL Certificate Check': 'Certificate',
  'SSL Certificate Hostname Mismatch': 'Hostname mismatch',
  'SSLv3 Detection': 'SSLv3',
  'TLS 1.0 Detection': 'TLS 1.0',
  'TLS 1.1 Detection': 'TLS 1.1',
  'Response Code Check': 'Response codes',
  'HSTS Security Check': 'HSTS',
  'Security Headers Check': 'Security headers',
  'Cookie Secure Flag': 'Cookie Secure flag',
  'Cookie HttpOnly Flag': 'Cookie HttpOnly flag',
  'Laravel Debug Mode': 'Laravel debug mode',
  'Node.js Debug Mode': 'Node.js debug mode',
  'PHP Version Disclosure': 'PHP version',
  'IP Country Lookup': 'IP country',
}

/** The module list gets a filter box only when it is long enough to need one. */
const FILTER_THRESHOLD = 8

const WORST_WORDS: Partial<Record<Severity, string>> = {
  insecure: 'has insecure findings',
  warning: 'has warnings',
  error: 'has errors',
}

function worstStatus(items: ModuleResult[], module: string): Severity {
  // Informational modules report facts, never a verdict
  if (INFORMATIONAL_MODULES.has(module)) return 'info'
  return SEVERITY_ORDER.find((severity) => items.some((item) => item.status === severity)) ?? 'info'
}

function Elapsed({ start, end }: { start: number; end: number | null }) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (end) return
    const timer = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [end])
  return <span className="font-mono tabular-nums">{formatElapsed(Math.max(0, Math.floor(((end ?? now) - start) / 1000)))}</span>
}

interface SidebarProps {
  scan: ScanStatusResponse | null
  view: ResultsView
  onSelectView: (view: ResultsView) => void
  onNewScan: () => void
  /** Scroll to and focus a "needs a look" section in the main area */
  onJump: (id: string) => void
  connectionLost: boolean
  startedAt: number | null
  finishedAt: number | null
  /** Phones: the sidebar is a slide-in menu */
  open: boolean
  onClose: () => void
  /** Wide screens: the user folded the sidebar down to icons */
  collapsed: boolean
  onToggleCollapsed: () => void
}

export function Sidebar({
  scan,
  view,
  onSelectView,
  onNewScan,
  onJump,
  connectionLost,
  startedAt,
  finishedAt,
  open,
  onClose,
  collapsed,
  onToggleCollapsed,
}: SidebarProps) {
  const [moduleQuery, setModuleQuery] = useState('')
  const closeRef = useRef<HTMLButtonElement>(null)

  // Opening the menu on a phone moves focus into it; Escape closes it
  useEffect(() => {
    if (!open) return
    closeRef.current?.focus()
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose()
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [open, onClose])

  // "Rail" = icons only: always between md and lg, and from lg up when the user folds it.
  // Every class is written out in full so Tailwind can see it.
  const railLabel = collapsed ? 'md:sr-only' : 'md:max-lg:sr-only'
  const railHide = collapsed ? 'md:hidden' : 'md:max-lg:hidden'
  const railCenter = collapsed ? 'md:justify-center md:px-0' : 'md:max-lg:justify-center md:max-lg:px-0'
  const railInset = collapsed ? 'md:mx-2' : 'md:max-lg:mx-2'

  const results = scan?.results ?? null
  const isScanning = isScanActive(scan?.status)
  const modules = useMemo(() => (scan ? sortModuleNames(scan.modules) : []), [scan])
  const multiModule = modules.length > 1
  const targetCount = useMemo(() => (results ? summarizeTargets(results).length : 0), [results])
  const issueCount = useMemo(() => (results ? groupIssues(results).groups.length : 0), [results])

  const needle = moduleQuery.trim().toLowerCase()
  const categories = MODULE_CATEGORIES.map((category) => ({
    ...category,
    modules: category.modules.filter(
      (name) => modules.includes(name) && (!needle || name.toLowerCase().includes(needle) || (SHORT_NAME[name] ?? '').toLowerCase().includes(needle)),
    ),
  })).filter((category) => category.modules.length > 0)
  // Modules the form does not know (older server) still get listed
  const uncategorized = modules.filter(
    (name) => !MODULE_CATEGORIES.some((category) => (category.modules as string[]).includes(name)) && (!needle || name.toLowerCase().includes(needle)),
  )
  const showCategoryLabels = categories.length + (uncategorized.length ? 1 : 0) > 1

  const skippedCount = scan?.skippedTargets.length ?? 0
  const errorCount = scan?.errors.length ?? 0
  const percent = Math.round(Math.min(100, Math.max(0, scan?.progress.percent ?? 0)))

  const itemClass = (active: boolean) =>
    `focus-ring flex h-8 w-full items-center gap-2.5 rounded-md px-2.5 text-left text-[13px] transition-colors duration-150 ease-out ${railCenter} ${
      active ? 'bg-ink-800 text-fg shadow-[inset_0_1px_0_rgba(255,255,255,0.05)]' : 'text-fg-2 hover:bg-ink-850 hover:text-fg'
    }`

  const renderModule = (name: string) => {
    const items = results?.[name]
    const hasItems = Boolean(items && items.length)
    const errored = scan?.errors.some((error) => error.module === name) ?? false
    const status: Severity | null = hasItems ? worstStatus(items!, name) : errored ? 'error' : null
    const isActive = view === moduleView(name)
    const label = SHORT_NAME[name] ?? name
    let meta: string
    // Waiting modules stay quiet (a grey dot, no text) so a full scan is not a column of spinners
    const isWaiting = !hasItems && !errored && isScanning
    if (hasItems) meta = String(items!.length)
    else if (isWaiting) meta = ''
    else meta = errored ? 'error' : '0'

    return (
      <li key={name}>
        <button
          type="button"
          onClick={() => onSelectView(moduleView(name))}
          aria-current={isActive || undefined}
          title={name}
          className={itemClass(isActive)}
        >
          <StatusDot status={status ?? 'pending'} />
          <span className={`min-w-0 flex-1 truncate ${railLabel}`}>
            {label}
            {status && WORST_WORDS[status] && <span className="sr-only">, {WORST_WORDS[status]}</span>}
            {isWaiting && <span className="sr-only">, waiting for results</span>}
          </span>
          <span className={`font-mono text-[11px] text-fg-3 tabular-nums ${railHide}`}>{meta}</span>
        </button>
      </li>
    )
  }

  const sectionLabel = `px-3 pb-1 pt-4 text-[11px] text-fg-3 ${railHide}`

  return (
    <aside
      id="scan-sidebar"
      aria-label="Scan navigation"
      className={`fixed inset-y-0 left-0 z-40 flex w-72 shrink-0 flex-col border-r border-white/[0.08] bg-ink-950 transition-transform duration-200 ease-out motion-reduce:transition-none md:sticky md:top-0 md:z-auto md:h-screen md:translate-x-0 md:visible ${
        open ? 'translate-x-0' : '-translate-x-full invisible'
      } ${collapsed ? 'md:w-14' : 'md:w-14 lg:w-60'}`}
    >
      {/* Brand row */}
      <div className={`flex h-14 shrink-0 items-center gap-2.5 border-b border-white/[0.08] px-4 ${railCenter}`}>
        <Shield size={18} className={`shrink-0 text-fg-2 ${collapsed ? 'lg:hidden' : ''}`} aria-hidden="true" />
        <span className={`text-base font-medium text-fg ${railLabel}`}>SecVal</span>
        <button
          type="button"
          onClick={onToggleCollapsed}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          aria-expanded={!collapsed}
          aria-controls="scan-sidebar"
          className={`focus-ring hidden h-8 w-8 items-center justify-center rounded-md text-fg-3 hover:bg-ink-850 hover:text-fg lg:inline-flex ${collapsed ? '' : 'ml-auto'}`}
        >
          {collapsed ? <PanelLeftOpen size={16} aria-hidden="true" /> : <PanelLeftClose size={16} aria-hidden="true" />}
        </button>
        <button
          ref={closeRef}
          type="button"
          onClick={onClose}
          aria-label="Close menu"
          className="focus-ring ml-auto inline-flex h-8 w-8 items-center justify-center rounded-md text-fg-3 hover:bg-ink-850 hover:text-fg md:hidden"
        >
          <X size={16} aria-hidden="true" />
        </button>
      </div>

      <div className="flex min-h-0 flex-1 flex-col overflow-y-auto overflow-x-hidden pb-2">
        {/* This scan */}
        {scan && (
          <div
            className={`mx-3 mt-3 rounded-lg border border-white/[0.08] bg-ink-850 px-3 py-2.5 ${railInset} ${collapsed ? 'md:px-0' : 'md:max-lg:px-0'} ${
              // Icons-only mode shows just the spinner; a finished scan has nothing to show there
              scan.status === 'running' ? '' : railHide
            }`}
            title={`${SCAN_STATUS_LABEL[scan.status]}, ${percent}%`}
          >
            <div className={`flex items-center gap-2 ${railCenter}`}>
              {scan.status === 'running' && (
                <Loader2 size={13} className="shrink-0 animate-spin text-accent motion-reduce:animate-none" aria-hidden="true" />
              )}
              <span className={`text-[13px] font-medium text-fg ${railLabel}`}>{SCAN_STATUS_LABEL[scan.status]}</span>
              <span className={`ml-auto font-mono text-xs text-fg-2 tabular-nums ${railHide}`}>{percent}%</span>
            </div>
            <p className={`mt-1 text-xs text-fg-3 ${railHide}`}>
              {plural(scan.targets.length, 'target')} · {scan.progress.completedModules} of {plural(scan.progress.totalModules, 'module')}
              {startedAt && (
                <>
                  {' · '}
                  <Elapsed start={startedAt} end={finishedAt} />
                </>
              )}
              {scan.progress.totalBatches > 1 && (
                <> · batch {Math.min(scan.progress.completedBatches + 1, scan.progress.totalBatches)} of {scan.progress.totalBatches}</>
              )}
            </p>
            <div
              className={`mt-2 h-1 overflow-hidden rounded-full bg-ink-800 ${railHide}`}
              role="progressbar"
              aria-label="Scan progress"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={percent}
            >
              <div
                className={`h-full w-full origin-left rounded-full transition-transform duration-300 ease-out motion-reduce:transition-none ${
                  scan.status === 'running' ? 'bg-accent' : scan.status === 'pending' ? 'bg-fg-3' : scan.status === 'done' ? 'bg-sev-secure' : scan.status === 'partial' ? 'bg-sev-warning' : 'bg-sev-insecure'
                }`}
                style={{ transform: `scaleX(${percent / 100})` }}
              />
            </div>
          </div>
        )}

        {scan && (
          <div className={`mx-3 mt-3 ${railInset}`}>
            <button
              type="button"
              onClick={onNewScan}
              title={isScanning ? 'Stop this scan and start a new one' : 'Start a new scan'}
              className={`btn-primary w-full ${collapsed ? 'md:px-0' : 'md:max-lg:px-0'}`}
            >
              <Plus size={16} aria-hidden="true" />
              <span className={railLabel}>New scan</span>
            </button>
          </div>
        )}

        {scan && multiModule && (
          <nav aria-label="Results" className="px-2">
            <p className={sectionLabel}>Views</p>
            <ul className="space-y-px">
              <li>
                <button type="button" onClick={() => onSelectView('target')} aria-current={view === 'target' || undefined} title="By target" className={itemClass(view === 'target')}>
                  <Crosshair size={15} className="shrink-0" aria-hidden="true" />
                  <span className={`flex-1 ${railLabel}`}>By target</span>
                  <span className={`font-mono text-[11px] text-fg-3 tabular-nums ${railHide}`}>{targetCount}</span>
                </button>
              </li>
              <li>
                <button type="button" onClick={() => onSelectView('issue')} aria-current={view === 'issue' || undefined} title="By issue" className={itemClass(view === 'issue')}>
                  <AlertTriangle size={15} className="shrink-0" aria-hidden="true" />
                  <span className={`flex-1 ${railLabel}`}>By issue</span>
                  <span className={`font-mono text-[11px] text-fg-3 tabular-nums ${railHide}`}>{issueCount}</span>
                </button>
              </li>
            </ul>

            <p className={sectionLabel}>Modules</p>
            {modules.length > FILTER_THRESHOLD && (
              <div className={`relative mb-1 ${railHide}`}>
                <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-3" aria-hidden="true" />
                <input
                  value={moduleQuery}
                  onChange={(event) => setModuleQuery(event.target.value)}
                  placeholder="Filter modules"
                  aria-label="Filter modules"
                  className="input-field h-10 py-0 pl-8 sm:h-8"
                />
              </div>
            )}
            {categories.map((category) => (
              <div key={category.id}>
                {showCategoryLabels && <p className={`px-3 pb-0.5 pt-2 text-[11px] text-fg-3 ${railHide}`}>{category.title}</p>}
                <ul className="space-y-px">{category.modules.map(renderModule)}</ul>
              </div>
            ))}
            {uncategorized.length > 0 && (
              <div>
                {showCategoryLabels && <p className={`px-3 pb-0.5 pt-2 text-[11px] text-fg-3 ${railHide}`}>Other</p>}
                <ul className="space-y-px">{uncategorized.map(renderModule)}</ul>
              </div>
            )}
            {categories.length === 0 && uncategorized.length === 0 && (
              <p className={`px-3 py-2 text-xs text-fg-3 ${railHide}`}>No modules match</p>
            )}
          </nav>
        )}

        {(skippedCount > 0 || errorCount > 0) && (
          <div className="px-2">
            <p className={sectionLabel}>Needs a look</p>
            <ul className="space-y-px">
              {skippedCount > 0 && (
                <li>
                  <button type="button" onClick={() => onJump('skipped-targets')} title="Skipped targets" className={itemClass(false)}>
                    <Ban size={15} className="shrink-0" aria-hidden="true" />
                    <span className={`flex-1 ${railLabel}`}>Skipped targets</span>
                    <span className={`font-mono text-[11px] text-fg-3 tabular-nums ${railHide}`}>{skippedCount}</span>
                  </button>
                </li>
              )}
              {errorCount > 0 && (
                <li>
                  <button type="button" onClick={() => onJump('module-errors')} title="Modules with problems" className={itemClass(false)}>
                    <AlertTriangle size={15} className="shrink-0 text-sev-warning" aria-hidden="true" />
                    <span className={`flex-1 ${railLabel}`}>Module errors</span>
                    <span className={`font-mono text-[11px] text-fg-3 tabular-nums ${railHide}`}>{errorCount}</span>
                  </button>
                </li>
              )}
            </ul>
          </div>
        )}
      </div>

      {/* Footer: the privacy promise and server status */}
      <div className="shrink-0 space-y-1 border-t border-white/[0.08] p-2">
        <div
          className={`flex gap-2 rounded-lg px-2.5 py-2 text-xs text-fg-2 ${railCenter}`}
          title="Not saved: this scan exists only in this tab"
        >
          <Lock size={14} className="mt-px shrink-0 text-fg-3" aria-hidden="true" />
          <p className={railLabel}>
            <span className="font-medium text-fg">Not saved.</span> This scan exists only in this tab. Closing it or starting a new scan clears it.
          </p>
        </div>
        <div className={`flex items-center gap-2 px-2.5 py-1 text-[11px] text-fg-3 ${railHide}`}>
          {scan && <span className={railLabel}>{connectionLost ? 'Reconnecting to server' : 'Server connected'}</span>}
          <span className={`ml-auto font-mono ${railHide}`}>v0.1.0</span>
        </div>
      </div>
    </aside>
  )
}
