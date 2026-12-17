import { memo, useMemo, useState } from 'react'
import { ChevronDown, Search, X } from 'lucide-react'
import type { ModuleResult } from '../types'
import { SEVERITY_LABEL, detailOf, summarizeTargets, type TargetSummary } from '../utils/findings'
import { plural } from '../utils/plural'
import { StatusDot } from './StatusDot'

interface TargetOverviewProps {
  results: Record<string, ModuleResult[]>
}

/** "1 insecure · 2 warnings · 11 checks passed" */
function summaryLine(summary: TargetSummary): string {
  const parts: string[] = []
  if (summary.counts.insecure) parts.push(`${summary.counts.insecure} insecure`)
  if (summary.counts.warning) parts.push(plural(summary.counts.warning, 'warning'))
  if (summary.counts.error) parts.push(plural(summary.counts.error, 'error'))
  if (summary.counts.secure) parts.push(`${plural(summary.counts.secure, 'check')} passed`)
  return parts.join(' · ') || 'Informational results only'
}

/** The selected host's findings: problems first, passing checks behind a toggle. */
function HostDetail({ summary }: { summary: TargetSummary }) {
  const [showPassed, setShowPassed] = useState(false)
  const problems = summary.findings.filter((finding) => finding.item.status !== 'secure')
  const passed = summary.findings.filter((finding) => finding.item.status === 'secure')
  const passedId = `passed-${summary.host}`

  const renderFinding = ({ module, item }: TargetSummary['findings'][number], index: number) => (
    <li key={`${module}-${index}`} className="rounded-lg border border-white/[0.08] bg-ink-950 px-3.5 py-2.5">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="inline-flex items-center gap-2 text-[13px] font-medium text-fg">
          <StatusDot status={item.status} />
          {module}
        </span>
        <span className="ml-auto text-xs text-fg-2">{SEVERITY_LABEL[item.status]}</span>
      </div>
      <p className="mt-1 pl-3.5 text-xs text-fg-2 break-words">{detailOf(item)}</p>
    </li>
  )

  return (
    <section aria-label={summary.host} className="min-w-0 space-y-4 p-5">
      <div>
        <h3 className="flex items-center gap-2 font-mono text-[15px] text-fg break-all">
          <StatusDot status={summary.verdict} />
          {summary.host}
        </h3>
        <p className="mt-1 text-xs text-fg-2">{summaryLine(summary)}</p>
      </div>

      {problems.length > 0 ? (
        <ul className="space-y-2">{problems.map(renderFinding)}</ul>
      ) : (
        <p className="text-[13px] text-fg-2">No problems found.</p>
      )}

      {passed.length > 0 && (
        <div>
          <button
            type="button"
            onClick={() => setShowPassed((value) => !value)}
            aria-expanded={showPassed}
            aria-controls={passedId}
            className="btn-link -ml-2"
          >
            <ChevronDown
              size={14}
              className={`transition-transform duration-150 ease-out motion-reduce:transition-none ${showPassed ? 'rotate-180' : ''}`}
              aria-hidden="true"
            />
            {showPassed ? 'Hide' : 'Show'} {plural(passed.length, 'passed check')}
          </button>
          {showPassed && (
            <ul id={passedId} className="mt-2 space-y-2">
              {passed.map(renderFinding)}
            </ul>
          )}
        </div>
      )}
    </section>
  )
}

/** Hosts on the left, the selected host's findings on the right; stacked on phones. */
export const TargetOverview = memo(function TargetOverview({ results }: TargetOverviewProps) {
  const [query, setQuery] = useState('')
  const [selectedHost, setSelectedHost] = useState<string | null>(null)
  const summaries = useMemo(() => summarizeTargets(results), [results])
  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return needle ? summaries.filter((summary) => summary.host.includes(needle)) : summaries
  }, [summaries, query])

  // The worst host is open by default, and a filter that hides the selection falls back to the first match
  const active = visible.find((summary) => summary.host === selectedHost) ?? visible[0]
  const needAttention = summaries.filter((summary) => summary.verdict === 'insecure' || summary.verdict === 'warning').length

  return (
    <div className="card overflow-hidden">
      <div className="flex flex-col gap-3 border-b border-white/[0.08] px-5 py-4 md:flex-row md:items-center md:justify-between">
        <h3 className="flex items-baseline gap-3 text-base font-medium text-fg">
          {plural(summaries.length, 'target')}
          <span className="text-[13px] font-normal text-fg-2">
            {needAttention > 0 ? `${needAttention} need attention` : 'No insecure findings or warnings'}
          </span>
        </h3>
        <div className="relative w-full md:w-52">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-fg-3" aria-hidden="true" />
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Filter targets"
            aria-label="Filter targets"
            className="input-field h-10 py-0 pl-8 pr-8 sm:h-8"
          />
          {query && (
            <button
              type="button"
              onClick={() => setQuery('')}
              aria-label="Clear filter"
              className="focus-ring absolute right-1 top-1/2 inline-flex h-7 w-7 -translate-y-1/2 items-center justify-center rounded text-fg-3 hover:text-fg"
            >
              <X size={14} aria-hidden="true" />
            </button>
          )}
        </div>
      </div>

      <div className="grid md:grid-cols-[minmax(14rem,20rem)_1fr]">
        <ul
          aria-label="Targets"
          className="max-h-[45vh] overflow-y-auto border-b border-white/[0.08] md:max-h-[70vh] md:border-b-0 md:border-r"
        >
          {visible.length > 0 ? (
            visible.map((summary) => {
              const isActive = summary === active
              return (
                <li key={summary.host} className="border-b border-white/[0.06] last:border-b-0">
                  <button
                    type="button"
                    onClick={() => setSelectedHost(summary.host)}
                    aria-current={isActive || undefined}
                    className={`focus-ring grid w-full grid-cols-[auto_1fr_auto] items-center gap-2.5 px-4 py-2.5 text-left transition-colors duration-150 ease-out ${
                      isActive ? 'bg-ink-800 shadow-[inset_2px_0_0_theme(colors.accent.DEFAULT)]' : 'hover:bg-white/[0.02]'
                    }`}
                  >
                    <StatusDot status={summary.verdict} />
                    <span className="font-mono text-[13px] text-fg break-all">{summary.host}</span>
                    <span className="text-xs text-fg-2">{SEVERITY_LABEL[summary.verdict]}</span>
                  </button>
                </li>
              )
            })
          ) : (
            <li className="p-6 text-center text-[13px] text-fg-3">
              {query ? 'No targets match the filter' : 'No results yet'}
            </li>
          )}
        </ul>

        {/* Keyed by host so "show passed checks" starts closed for each host */}
        {active && <HostDetail key={active.host} summary={active} />}
      </div>
    </div>
  )
})
