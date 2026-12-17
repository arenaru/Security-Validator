import { memo, useState, useMemo } from 'react'
import {
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronUp,
  ChevronsUpDown,
  Copy,
  Search,
  X,
} from 'lucide-react'
import type { ReactNode } from 'react'
import type { ModuleResult } from '../types'
import { STATUS_DOT_CLASS, StatusDot, sentenceCase } from './StatusDot'

interface ResultsTableProps {
  results: Record<string, ModuleResult[]>
}

function normalizeCell(value: unknown): string {
  if (value === null || value === undefined) return '-'
  const text = String(value).trim()
  if (!text || text.toLowerCase() === 'none (all found)') return '-'
  return text
}

function getRaw(item: ModuleResult, ...keys: string[]): unknown {
  if (!item.raw) return undefined
  for (const key of keys) {
    if (key in item.raw) {
      return item.raw[key]
    }
  }
  return undefined
}

function getUrl(item: ModuleResult): string {
  return normalizeCell(getRaw(item, 'URL', 'url', 'target', 'Target') ?? item.target)
}

function getDetail(item: ModuleResult): string {
  return normalizeCell(getRaw(item, 'Detail', 'details', 'Message', 'message', 'finding') ?? item.details)
}

function getPayload(item: ModuleResult): string {
  return normalizeCell(getRaw(item, 'payload', 'Payload'))
}

function getStatusLabel(item: ModuleResult): string {
  const status = normalizeCell(getRaw(item, 'Status', 'status') ?? item.status.toUpperCase())
  return status.toLowerCase() === 'safe' ? 'secure' : status
}

type ColumnDef = {
  key: string
  header: string
  className?: string
  sortable?: boolean
  sortValue?: (item: ModuleResult, index: number) => string | number
  render: (item: ModuleResult, index: number) => ReactNode
}

type SortDirection = 'asc' | 'desc'

type SortState = {
  key: string
  direction: SortDirection
}

const STATUS_PRIORITY: Record<string, number> = {
  ERROR: 5,
  INSECURE: 4,
  WARNING: 3,
  INFO: 2,
  SECURE: 1,
}

function getScoreNumber(value: string): number {
  const text = normalizeCell(value)
  if (text === '-') return -1
  const parts = text.split('/')
  const first = Number(parts[0])
  return Number.isFinite(first) ? first : -1
}

function compareSortValues(a: string | number, b: string | number, direction: SortDirection): number {
  const normalizedA = typeof a === 'string' ? a.trim() : a
  const normalizedB = typeof b === 'string' ? b.trim() : b

  // NaN is what Number() makes of "-" and "N/A" in numeric columns
  const isEmpty = (v: string | number) => v === '' || v === '-' || Number.isNaN(v)
  const emptyA = isEmpty(normalizedA)
  const emptyB = isEmpty(normalizedB)

  if (emptyA && emptyB) return 0
  if (emptyA) return 1
  if (emptyB) return -1

  let result = 0
  if (typeof normalizedA === 'number' && typeof normalizedB === 'number') {
    result = normalizedA - normalizedB
  } else {
    result = String(normalizedA).localeCompare(String(normalizedB), undefined, { sensitivity: 'base' })
  }

  return direction === 'asc' ? result : -result
}

function renderTargetLink(urlStr: string) {
  if (urlStr === '-') return <span>-</span>
  const href = urlStr.startsWith('http://') || urlStr.startsWith('https://') ? urlStr : `https://${urlStr}`
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className="group inline-flex items-center gap-1 rounded text-fg hover:text-accent break-all transition-colors duration-150 ease-out focus-ring"
    >
      <span>{urlStr}</span>
      <ArrowUpRight size={14} className="text-fg-3 group-hover:text-accent shrink-0" aria-hidden="true" />
    </a>
  )
}

/**
 * Renders an HTTP code as mono text: neutral for 2xx/3xx, amber for 4xx/5xx,
 * muted when there is no code at all.
 *
 * The tint is a readability aid for scanning a long list, not a severity
 * verdict — this module is reconnaissance and emits no status/severity field.
 *
 * N/A is deliberately its own bucket: the original rule tested only
 * startsWith('4') || startsWith('5'), so "N/A" fell through to the success
 * color and an unreachable host looked like a success.
 */
function renderCodeBadge(code: string) {
  if (code === '-' || code === 'N/A') {
    return <span className="font-mono text-fg-3">N/A</span>
  }

  const isClientOrServerError = code.startsWith('4') || code.startsWith('5')
  return (
    <span className={`font-mono tabular-nums ${isClientOrServerError ? 'text-sev-warning' : 'text-fg'}`}>
      {code}
    </span>
  )
}

function renderMissingHeaders(val: unknown) {
  const text = normalizeCell(val)
  if (text === '-') return <span className="text-fg-3">-</span>
  const headers = text.split(',').map((h) => h.trim()).filter(Boolean)
  return (
    <div className="space-y-1">
      <span className="text-sev-insecure tabular-nums">{headers.length} hilang</span>
      <p className="font-mono text-xs text-fg-2 leading-5 break-words">{headers.join(' · ')}</p>
    </div>
  )
}

function getColumnsForModule(moduleName: string): ColumnDef[] {
  const indexCol: ColumnDef = {
    key: 'index',
    header: '#',
    className: 'w-12 text-center',
    sortable: true,
    sortValue: (_, index) => index + 1,
    render: (_, index) => <span className="text-fg-3 text-xs font-mono tabular-nums">{index + 1}</span>,
  }

  const statusCol: ColumnDef = {
    key: 'status',
    header: 'Status',
    className: 'min-w-[120px]',
    sortable: true,
    sortValue: (item) => STATUS_PRIORITY[item.status.toUpperCase()] ?? 0,
    render: (item) => (
      <span className="inline-flex items-center gap-2 whitespace-nowrap text-fg">
        <StatusDot status={item.status} />
        {sentenceCase(getStatusLabel(item))}
      </span>
    ),
  }

  if (moduleName === 'SSL Certificate Check') {
    return [
      indexCol,
      { key: 'target', header: 'Target Domain', className: 'min-w-[260px]', sortable: true, sortValue: (item) => getUrl(item), render: (item) => renderTargetLink(getUrl(item)) },
      statusCol,
      {
        key: 'sisa_hari',
        header: 'Sisa Hari',
        className: 'min-w-[120px]',
        sortable: true,
        sortValue: (item) => Number(normalizeCell(getRaw(item, 'Sisa Hari'))),
        render: (item) => {
          const sisa = normalizeCell(getRaw(item, 'Sisa Hari'))
          // Colour follows the backend verdict, so UI and report use one threshold
          const tone = item.status === 'insecure' ? 'text-sev-insecure' : item.status === 'warning' ? 'text-sev-warning' : 'text-fg'
          return (
            <span className={`font-mono tabular-nums ${tone}`}>
              {sisa !== '-' ? `${sisa} hari` : '-'}
            </span>
          )
        },
      },
      { key: 'expired_date', header: 'Expired Date', className: 'min-w-[160px] font-mono text-xs', sortable: true, sortValue: (item) => normalizeCell(getRaw(item, 'Expired Date')), render: (item) => <span>{normalizeCell(getRaw(item, 'Expired Date'))}</span> },
      { key: 'detail', header: 'Detail', className: 'min-w-[220px]', sortable: true, sortValue: (item) => getDetail(item), render: (item) => <span className="text-fg-2 break-words">{getDetail(item)}</span> },
    ]
  }

  if (moduleName === 'SSL Certificate Hostname Mismatch') {
    return [
      indexCol,
      { key: 'target', header: 'Target Domain', className: 'min-w-[280px]', sortable: true, sortValue: (item) => getUrl(item), render: (item) => renderTargetLink(getUrl(item)) },
      statusCol,
      { key: 'detail', header: 'Detail', className: 'min-w-[260px]', sortable: true, sortValue: (item) => getDetail(item), render: (item) => <span className="text-fg-2 break-words">{getDetail(item)}</span> },
    ]
  }

  if (moduleName === 'SSLv3 Detection' || moduleName === 'TLS 1.0 Detection' || moduleName === 'TLS 1.1 Detection') {
    return [
      indexCol,
      { key: 'url', header: 'URL', className: 'min-w-[300px]', sortable: true, sortValue: (item) => getUrl(item), render: (item) => renderTargetLink(getUrl(item)) },
      statusCol,
      { key: 'detail', header: 'Detail', className: 'min-w-[260px]', sortable: true, sortValue: (item) => getDetail(item), render: (item) => <span className="text-fg-2 break-words">{getDetail(item)}</span> },
    ]
  }

  if (moduleName === 'Response Code Check') {
    // Pure recon: report the code, no status/severity. A 401 on an auth-gated
    // API and a 404 on an unused path are facts about the host, not findings.
    return [
      indexCol,
      { key: 'url', header: 'URL', className: 'min-w-[260px]', sortable: true, sortValue: (item) => getUrl(item), render: (item) => renderTargetLink(getUrl(item)) },
      {
        key: 'status_code',
        header: 'Status Code',
        className: 'min-w-[110px]',
        sortable: true,
        sortValue: (item) => Number(normalizeCell(getRaw(item, 'Status Code'))),
        render: (item) => renderCodeBadge(normalizeCell(getRaw(item, 'Status Code'))),
      },
      {
        key: 'final_code',
        header: 'Final Code',
        className: 'min-w-[110px]',
        sortable: true,
        sortValue: (item) => Number(normalizeCell(getRaw(item, 'Final Code'))),
        render: (item) => {
          const first = normalizeCell(getRaw(item, 'Status Code'))
          const final = normalizeCell(getRaw(item, 'Final Code'))
          return (
            <span className="inline-flex items-center gap-1.5">
              {renderCodeBadge(final)}
              {final !== first && final !== '-' && (
                <span className="text-[11px] text-fg-3 font-mono" title={`Redirected from ${first}`}>
                  via {first}
                </span>
              )}
            </span>
          )
        },
      },
      {
        key: 'final_url',
        header: 'Final URL',
        className: 'min-w-[260px]',
        sortable: true,
        sortValue: (item) => normalizeCell(getRaw(item, 'Final URL')),
        render: (item) => {
          const final = normalizeCell(getRaw(item, 'Final URL'))
          const url = getUrl(item)
          if (final === '-' || final === url) return <span className="text-fg-3">-</span>
          return renderTargetLink(final)
        },
      },
      { key: 'message', header: 'Message', className: 'min-w-[200px]', sortable: true, sortValue: (item) => normalizeCell(getRaw(item, 'Message')), render: (item) => <span className="text-fg-2 break-words">{normalizeCell(getRaw(item, 'Message'))}</span> },
    ]
  }

  if (moduleName === 'HSTS Security Check') {
    return [
      indexCol,
      { key: 'url', header: 'URL', className: 'min-w-[300px]', sortable: true, sortValue: (item) => getUrl(item), render: (item) => renderTargetLink(getUrl(item)) },
      statusCol,
      { key: 'details', header: 'Details', className: 'min-w-[280px]', sortable: true, sortValue: (item) => getDetail(item), render: (item) => <span className="text-fg-2 break-words">{getDetail(item)}</span> },
    ]
  }

  if (moduleName === 'Security Headers Check') {
    return [
      indexCol,
      { key: 'url', header: 'URL', className: 'min-w-[260px]', sortable: true, sortValue: (item) => getUrl(item), render: (item) => renderTargetLink(getUrl(item)) },
      { key: 'status_code', header: 'Status Code', className: 'min-w-[110px] font-mono', sortable: true, sortValue: (item) => Number(normalizeCell(getRaw(item, 'Status Code'))), render: (item) => <span>{normalizeCell(getRaw(item, 'Status Code'))}</span> },
      { key: 'redirects', header: 'Redirects', className: 'min-w-[100px] font-mono', sortable: true, sortValue: (item) => Number(normalizeCell(getRaw(item, 'Redirects'))), render: (item) => <span>{normalizeCell(getRaw(item, 'Redirects'))}</span> },
      { key: 'missing_headers', header: 'Missing Headers', className: 'min-w-[320px]', sortable: true, sortValue: (item) => normalizeCell(getRaw(item, 'Missing Headers')), render: (item) => renderMissingHeaders(getRaw(item, 'Missing Headers')) },
      {
        key: 'score',
        header: 'Score',
        className: 'min-w-[100px]',
        sortable: true,
        sortValue: (item) => getScoreNumber(normalizeCell(getRaw(item, 'Score'))),
        render: (item) => (
          <span className="font-mono tabular-nums text-fg">
            {normalizeCell(getRaw(item, 'Score'))}
          </span>
        ),
      },
    ]
  }

  if (moduleName === 'Cookie Secure Flag' || moduleName === 'Cookie HttpOnly Flag') {
    return [
      indexCol,
      { key: 'url', header: 'URL', className: 'min-w-[300px]', sortable: true, sortValue: (item) => getUrl(item), render: (item) => renderTargetLink(getUrl(item)) },
      statusCol,
      { key: 'message', header: 'Message', className: 'min-w-[280px]', sortable: true, sortValue: (item) => normalizeCell(getRaw(item, 'message', 'Message') ?? item.details), render: (item) => <span className="text-fg-2 break-words">{normalizeCell(getRaw(item, 'message', 'Message') ?? item.details)}</span> },
    ]
  }

  if (moduleName === 'Laravel Debug Mode' || moduleName === 'Node.js Debug Mode') {
    return [
      indexCol,
      { key: 'target', header: 'Target Domain', className: 'min-w-[260px]', sortable: true, sortValue: (item) => getUrl(item), render: (item) => renderTargetLink(getUrl(item)) },
      statusCol,
      { key: 'payload', header: 'Trigger / Payload', className: 'min-w-[220px]', sortable: true, sortValue: (item) => getPayload(item), render: (item) => <span className="text-fg-2 font-mono text-xs break-all">{getPayload(item)}</span> },
      {
        key: 'bukti_error',
        header: 'Bukti Error',
        className: 'min-w-[320px]',
        sortable: true,
        sortValue: (item) => normalizeCell(getRaw(item, 'finding', 'Finding', 'Error', 'error') ?? item.details),
        render: (item) => (
          <span className="text-fg-2 text-xs break-words">{normalizeCell(getRaw(item, 'finding', 'Finding', 'Error', 'error') ?? item.details)}</span>
        ),
      },
    ]
  }

  if (moduleName === 'PHP Version Disclosure') {
    return [
      indexCol,
      { key: 'url', header: 'URL', className: 'min-w-[300px]', sortable: true, sortValue: (item) => getUrl(item), render: (item) => renderTargetLink(getUrl(item)) },
      statusCol,
      { key: 'detail', header: 'Detail', className: 'min-w-[300px]', sortable: true, sortValue: (item) => getDetail(item), render: (item) => <span className="text-fg-2 break-words">{getDetail(item)}</span> },
    ]
  }

  if (moduleName === 'IP Country Lookup') {
    return [
      indexCol,
      { key: 'url', header: 'Target', className: 'min-w-[260px]', sortable: true, sortValue: (item) => getUrl(item), render: (item) => renderTargetLink(getUrl(item)) },
      statusCol,
      { key: 'ip', header: 'IP Address', className: 'min-w-[150px] font-mono', sortable: true, sortValue: (item) => normalizeCell(getRaw(item, 'IP')), render: (item) => <span className="font-mono text-fg">{normalizeCell(getRaw(item, 'IP'))}</span> },
      { key: 'country', header: 'Country', className: 'min-w-[180px]', sortable: true, sortValue: (item) => normalizeCell(getRaw(item, 'Country')), render: (item) => <span className="text-fg">{normalizeCell(getRaw(item, 'Country Code')) !== '-' ? `${normalizeCell(getRaw(item, 'Country Code'))} — ` : ''}{normalizeCell(getRaw(item, 'Country'))}</span> },
      { key: 'city', header: 'City', className: 'min-w-[140px]', sortable: true, sortValue: (item) => normalizeCell(getRaw(item, 'City')), render: (item) => <span className="text-fg">{normalizeCell(getRaw(item, 'City'))}</span> },
      { key: 'isp', header: 'ISP', className: 'min-w-[220px]', sortable: true, sortValue: (item) => normalizeCell(getRaw(item, 'ISP')), render: (item) => <span className="text-fg-2 break-words">{normalizeCell(getRaw(item, 'ISP'))}</span> },
      { key: 'as', header: 'AS', className: 'min-w-[220px]', sortable: true, sortValue: (item) => normalizeCell(getRaw(item, 'AS')), render: (item) => <span className="text-fg-3 font-mono text-xs break-all">{normalizeCell(getRaw(item, 'AS'))}</span> },
    ]
  }

  return [
    indexCol,
    { key: 'target', header: 'Target', className: 'min-w-[280px]', sortable: true, sortValue: (item) => getUrl(item), render: (item) => renderTargetLink(getUrl(item)) },
    statusCol,
    { key: 'detail', header: 'Detail', className: 'min-w-[260px]', sortable: true, sortValue: (item) => getDetail(item), render: (item) => <span className="text-fg-2 break-words">{getDetail(item)}</span> },
  ]
}

/** Status groups for the findings strip, most severe first. */
const SUMMARY_ORDER = ['insecure', 'warning', 'info', 'secure', 'error'] as const
type SummaryKey = typeof SUMMARY_ORDER[number]
const SUMMARY_KEYS: Record<SummaryKey, string[]> = {
  insecure: ['insecure'],
  warning: ['warning'],
  info: ['info', 'disclosure'],
  secure: ['secure', 'valid'],
  error: ['error'],
}
const SUMMARY_LABEL: Record<SummaryKey, string> = {
  insecure: 'Insecure',
  warning: 'Warning',
  info: 'Info',
  secure: 'Secure',
  error: 'Error',
}

// Memoised: the parent re-renders on every poll, but results only change when a module finishes
export const ResultsTable = memo(function ResultsTable({ results }: ResultsTableProps) {
  const [selectedModule, setSelectedModule] = useState<string | null>(null)
  const [moduleSearch, setModuleSearch] = useState('')
  const [sortByModule, setSortByModule] = useState<Record<string, SortState>>({})
  const [selectedRowsByModule, setSelectedRowsByModule] = useState<Record<string, number[]>>({})
  const [selectionAnchorByModule, setSelectionAnchorByModule] = useState<Record<string, number>>({})
  const [copied, setCopied] = useState(false)

  const moduleEntries = useMemo(() => Object.entries(results), [results])
  const activeModuleName = moduleEntries.some(([moduleName]) => moduleName === selectedModule)
    ? selectedModule!
    : moduleEntries[0]?.[0]
  const activeItems = useMemo(
    () => moduleEntries.find(([moduleName]) => moduleName === activeModuleName)?.[1] ?? [],
    [moduleEntries, activeModuleName],
  )

  const activeColumns = useMemo(() => getColumnsForModule(activeModuleName ?? ''), [activeModuleName])
  const activeSortState = sortByModule[activeModuleName ?? '']
  const selectedRows = selectedRowsByModule[activeModuleName ?? ''] ?? []
  const selectedRowSet = new Set(selectedRows)

  const getModuleSummary = (items: ModuleResult[]) => {
    return items.reduce(
      (summary, item) => {
        summary[item.status] = (summary[item.status] ?? 0) + 1
        return summary
      },
      {} as Record<string, number>
    )
  }

  // Filter items by quick search inside module
  const filteredItems = useMemo(() => {
    const rows = activeItems.map((item, originalIndex) => ({ item, originalIndex }))
    if (!moduleSearch.trim()) return rows
    const q = moduleSearch.toLowerCase()
    return rows.filter(({ item }) => {
      const url = getUrl(item).toLowerCase()
      const detail = getDetail(item).toLowerCase()
      return url.includes(q) || detail.includes(q)
    })
  }, [activeItems, moduleSearch])

  const sortedRows = useMemo(() => {
    const rows = filteredItems
    if (!activeSortState) return rows

    const column = activeColumns.find((item) => item.key === activeSortState.key)
    if (!column?.sortable || !column.sortValue) return rows

    return [...rows].sort((first, second) => {
      const firstValue = column.sortValue!(first.item, first.originalIndex)
      const secondValue = column.sortValue!(second.item, second.originalIndex)
      return compareSortValues(firstValue, secondValue, activeSortState.direction)
    })
  }, [filteredItems, activeSortState, activeColumns])

  const allRowsSelected = sortedRows.length > 0 && sortedRows.every((row) => selectedRowSet.has(row.originalIndex))

  const toggleSort = (column: ColumnDef) => {
    if (!column.sortable || !activeModuleName) return

    setSortByModule((previous) => {
      const current = previous[activeModuleName]
      if (!current || current.key !== column.key) {
        return { ...previous, [activeModuleName]: { key: column.key, direction: 'asc' } }
      }

      const nextDirection: SortDirection = current.direction === 'asc' ? 'desc' : 'asc'
      return { ...previous, [activeModuleName]: { key: column.key, direction: nextDirection } }
    })
  }

  const toggleRowSelection = (originalIndex: number, sortedIndex: number, selectRange: boolean) => {
    if (!activeModuleName) return

    setSelectedRowsByModule((previous) => {
      const current = previous[activeModuleName] ?? []
      const anchor = selectionAnchorByModule[activeModuleName]

      const anchorSortedIndex = sortedRows.findIndex((row) => row.originalIndex === anchor)

      // A filtered-out anchor has no position, so fall back to a single toggle
      if (selectRange && anchorSortedIndex !== -1) {
        const firstIndex = Math.min(anchorSortedIndex, sortedIndex)
        const lastIndex = Math.max(anchorSortedIndex, sortedIndex)
        const range = sortedRows.slice(firstIndex, lastIndex + 1).map((row) => row.originalIndex)
        const next = current.includes(originalIndex)
          ? current.filter((index) => !range.includes(index))
          : [...new Set([...current, ...range])]
        return { ...previous, [activeModuleName]: next }
      }

      const next = current.includes(originalIndex)
        ? current.filter((index) => index !== originalIndex)
        : [...current, originalIndex]
      return { ...previous, [activeModuleName]: next }
    })
    setSelectionAnchorByModule((previous) => ({ ...previous, [activeModuleName]: originalIndex }))
    setCopied(false)
  }

  const toggleAllRows = () => {
    if (!activeModuleName) return

    const visible = sortedRows.map((row) => row.originalIndex)
    setSelectedRowsByModule((previous) => {
      const current = previous[activeModuleName] ?? []
      const next = allRowsSelected
        ? current.filter((index) => !visible.includes(index))
        : [...new Set([...current, ...visible])]
      return { ...previous, [activeModuleName]: next }
    })
    setSelectionAnchorByModule((previous) => ({ ...previous, [activeModuleName]: visible[0] ?? 0 }))
    setCopied(false)
  }

  const copySelectedUrls = async () => {
    const urls = selectedRows
      .map((index) => getUrl(activeItems[index]))
      .filter((url) => url !== '-')

    if (!urls.length) return

    await navigator.clipboard.writeText(urls.join('\n'))
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  if (moduleEntries.length === 0) {
    return <div className="card p-8 text-center text-[13px] text-fg-2">Belum ada modul yang selesai dipindai</div>
  }

  const activeSummary = getModuleSummary(activeItems)
  const strip = SUMMARY_ORDER.map((key) => ({
    key,
    count: SUMMARY_KEYS[key].reduce((sum, status) => sum + (activeSummary[status] ?? 0), 0),
  })).filter((part) => part.count > 0)

  return (
    <div className="space-y-4">
      {/* Module selector: dropdown on mobile, tabs on desktop */}
      <div className="sm:hidden">
        <label className="sr-only" htmlFor="module-select">Modul</label>
        <select
          id="module-select"
          value={activeModuleName}
          onChange={(e) => {
            setSelectedModule(e.target.value)
            setModuleSearch('')
          }}
          className="input-field"
        >
          {moduleEntries.map(([name, items]) => (
            <option key={name} value={name}>
              {name} ({items.length})
            </option>
          ))}
        </select>
      </div>

      <div className="hidden sm:flex items-center gap-1 overflow-x-auto pb-1" role="tablist" aria-label="Modul">
        {moduleEntries.map(([name, items]) => {
          const summary = getModuleSummary(items)
          const isActive = name === activeModuleName
          const hasInsecure = (summary.insecure ?? 0) > 0
          const hasWarning = (summary.warning ?? 0) > 0

          return (
            <button
              key={name}
              type="button"
              role="tab"
              aria-selected={isActive}
              onClick={() => {
                setSelectedModule(name)
                setModuleSearch('')
              }}
              className={`focus-ring shrink-0 h-8 px-3 rounded-lg border text-[13px] inline-flex items-center gap-2 transition-colors duration-150 ease-out ${
                isActive
                  ? 'bg-ink-800 border-white/[0.08] text-fg shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]'
                  : 'border-transparent text-fg-2 hover:bg-ink-850 hover:text-fg'
              }`}
            >
              {hasInsecure && <StatusDot status="insecure" title="Ada temuan insecure" />}
              {!hasInsecure && hasWarning && <StatusDot status="warning" title="Ada temuan warning" />}
              <span>{name}</span>
              <span className="font-mono text-xs text-fg-3 tabular-nums">{items.length}</span>
            </button>
          )
        })}
      </div>

      {activeModuleName && (
        <section className="card overflow-hidden">
          <div className="border-b border-white/[0.08] px-5 py-4 space-y-3">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
              <h3 className="flex items-baseline gap-3 text-base font-medium text-fg">
                {activeModuleName}
                <span className="font-mono text-xs font-normal text-fg-3 tabular-nums">{activeItems.length} hasil</span>
              </h3>

              <div className="flex items-center gap-2 flex-wrap">
                <div className="relative">
                  <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-fg-3" aria-hidden="true" />
                  <input
                    type="text"
                    value={moduleSearch}
                    onChange={(e) => setModuleSearch(e.target.value)}
                    placeholder="Filter"
                    aria-label="Filter tabel"
                    className="input-field h-8 py-0 pl-8 pr-8 w-52"
                  />
                  {moduleSearch && (
                    <button
                      type="button"
                      onClick={() => setModuleSearch('')}
                      aria-label="Hapus filter"
                      className="focus-ring absolute right-2 top-1/2 -translate-y-1/2 rounded text-fg-3 hover:text-fg"
                    >
                      <X size={14} />
                    </button>
                  )}
                </div>

                <button
                  type="button"
                  onClick={copySelectedUrls}
                  disabled={selectedRows.length === 0}
                  className="btn-secondary"
                  title="Salin URL yang dicentang"
                >
                  {copied ? (
                    <Check size={16} className="text-sev-secure" aria-hidden="true" />
                  ) : (
                    <Copy size={16} className="text-fg-2" aria-hidden="true" />
                  )}
                  <span>{copied ? 'Tersalin' : 'Salin target'}</span>
                  {!copied && <span className="font-mono text-xs text-fg-3 tabular-nums">{selectedRows.length}</span>}
                </button>
              </div>
            </div>

            {/* Findings strip: share of each status in this module */}
            {strip.length > 0 && activeItems.length > 0 && (
              <div className="flex flex-col sm:flex-row sm:items-center gap-3">
                <div className="flex h-1.5 w-full sm:flex-1 overflow-hidden rounded-full bg-ink-800 gap-px" aria-hidden="true">
                  {strip.map((part) => (
                    <div
                      key={part.key}
                      className={STATUS_DOT_CLASS[part.key]}
                      style={{ width: `${(part.count / activeItems.length) * 100}%` }}
                    />
                  ))}
                </div>
                <ul className="flex items-center gap-4 text-xs text-fg-2">
                  {strip.map((part) => (
                    <li key={part.key} className="inline-flex items-center gap-2">
                      <StatusDot status={part.key} />
                      {SUMMARY_LABEL[part.key]}
                      <span className="font-mono text-fg tabular-nums">{part.count}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-[13px] text-left">
              <thead className="bg-ink-950 border-b border-white/[0.08] text-xs text-fg-3">
                <tr>
                  <th className="w-10 px-4 py-2 text-center font-normal">
                    <input
                      type="checkbox"
                      checked={allRowsSelected}
                      onChange={toggleAllRows}
                      aria-label="Pilih semua baris"
                      className="checkbox"
                    />
                  </th>
                  {activeColumns.map((column, index) => {
                    const isSorted = activeSortState?.key === column.key
                    return (
                      <th
                        key={`${activeModuleName}-head-${index}`}
                        className={`px-4 py-2 font-normal ${(column.className || '').replace(/\bfont-mono\b/g, '')}`}
                        aria-sort={isSorted ? (activeSortState.direction === 'asc' ? 'ascending' : 'descending') : undefined}
                      >
                        {column.sortable ? (
                          <button
                            type="button"
                            onClick={() => toggleSort(column)}
                            className={`focus-ring group inline-flex items-center gap-1 rounded transition-colors duration-150 ease-out hover:text-fg ${
                              isSorted ? 'text-fg' : ''
                            }`}
                          >
                            <span>{column.header}</span>
                            {isSorted ? (
                              activeSortState.direction === 'asc' ? (
                                <ChevronUp size={14} aria-hidden="true" />
                              ) : (
                                <ChevronDown size={14} aria-hidden="true" />
                              )
                            ) : (
                              <ChevronsUpDown size={14} className="opacity-0 group-hover:opacity-100 transition-opacity" aria-hidden="true" />
                            )}
                          </button>
                        ) : (
                          column.header
                        )}
                      </th>
                    )
                  })}
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {sortedRows.length > 0 ? (
                  sortedRows.map((row, index) => {
                    const isSelected = selectedRowSet.has(row.originalIndex)
                    return (
                      <tr
                        key={row.originalIndex}
                        className={`align-top transition-colors duration-150 ease-out ${
                          isSelected ? 'bg-accent/[0.08]' : 'hover:bg-white/[0.02]'
                        }`}
                      >
                        <td className="px-4 py-3 text-center">
                          <input
                            type="checkbox"
                            checked={isSelected}
                            onChange={(event) =>
                              toggleRowSelection(
                                row.originalIndex,
                                index,
                                event.nativeEvent instanceof MouseEvent && event.nativeEvent.shiftKey
                              )
                            }
                            aria-label={`Select ${getUrl(row.item)}`}
                            className="checkbox"
                          />
                        </td>
                        {activeColumns.map((column, columnIndex) => (
                          <td
                            key={`${activeModuleName}-row-${index}-col-${columnIndex}`}
                            className={`px-4 py-3 ${column.className || ''}`}
                          >
                            {column.render(row.item, row.originalIndex)}
                          </td>
                        ))}
                      </tr>
                    )
                  })
                ) : (
                  <tr>
                    <td colSpan={activeColumns.length + 1} className="p-8 text-center text-fg-3">
                      {moduleSearch ? 'Tidak ada baris yang cocok dengan filter' : 'Tidak ada data untuk modul ini'}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  )
})
