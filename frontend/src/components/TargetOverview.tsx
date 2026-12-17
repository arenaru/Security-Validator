import { memo, useMemo, useState } from 'react'
import { ChevronRight, Search, X } from 'lucide-react'
import type { ModuleResult } from '../types'
import { SEVERITY_LABEL, detailOf, summarizeTargets, type TargetSummary } from '../utils/findings'
import { plural } from '../utils/plural'
import { StatusDot } from './StatusDot'

interface TargetOverviewProps {
  results: Record<string, ModuleResult[]>
}

function CountCell({ value, tone }: { value: number; tone: string }) {
  return (
    <td className="px-4 py-3 font-mono tabular-nums text-right">
      <span className={value > 0 ? tone : 'text-fg-3'}>{value}</span>
    </td>
  )
}

function TargetRow({ summary }: { summary: TargetSummary }) {
  const [open, setOpen] = useState(false)
  const panelId = `findings-${summary.host}`
  // Passing checks are noise in the expanded list; show problems, then facts
  const shown = summary.findings.filter((finding) => finding.item.status !== 'secure')
  const passing = summary.findings.length - shown.length

  return (
    <>
      <tr className="align-middle transition-colors duration-150 ease-out hover:bg-white/[0.02]">
        <td className="px-4 py-2">
          <button
            type="button"
            onClick={() => setOpen((value) => !value)}
            aria-expanded={open}
            aria-controls={panelId}
            className="focus-ring inline-flex min-h-8 items-center gap-2 rounded text-left font-mono text-[13px] text-fg"
          >
            <ChevronRight
              size={14}
              className={`shrink-0 text-fg-3 transition-transform duration-150 ease-out ${open ? 'rotate-90' : ''}`}
              aria-hidden="true"
            />
            <span className="break-all">{summary.host}</span>
          </button>
        </td>
        <td className="px-4 py-3">
          <span className="inline-flex items-center gap-2 whitespace-nowrap text-fg">
            <StatusDot status={summary.verdict} />
            {SEVERITY_LABEL[summary.verdict]}
          </span>
        </td>
        <CountCell value={summary.counts.insecure} tone="text-sev-insecure" />
        <CountCell value={summary.counts.warning} tone="text-sev-warning" />
        <CountCell value={summary.counts.error} tone="text-fg" />
      </tr>
      {open && (
        <tr id={panelId} className="bg-ink-950">
          <td colSpan={5} className="px-4 pb-4 pt-1">
            {shown.length > 0 ? (
              <ul className="divide-y divide-white/[0.06] rounded-lg border border-white/[0.08]">
                {shown.map(({ module, item }, index) => (
                  <li key={`${module}-${index}`} className="grid gap-1 px-3 py-2 text-xs sm:grid-cols-[200px_100px_1fr] sm:gap-3">
                    <span className="font-medium text-fg">{module}</span>
                    <span className="inline-flex items-center gap-2 text-fg">
                      <StatusDot status={item.status} />
                      {SEVERITY_LABEL[item.status]}
                    </span>
                    <span className="break-words text-fg-2">{detailOf(item)}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-fg-2">No problems found.</p>
            )}
            {passing > 0 && <p className="mt-2 text-xs text-fg-3">{plural(passing, 'check')} passed</p>}
          </td>
        </tr>
      )}
    </>
  )
}

/** One row per host with its worst finding: answers "which hosts need attention" without opening every module. */
export const TargetOverview = memo(function TargetOverview({ results }: TargetOverviewProps) {
  const [query, setQuery] = useState('')
  const summaries = useMemo(() => summarizeTargets(results), [results])
  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return needle ? summaries.filter((summary) => summary.host.includes(needle)) : summaries
  }, [summaries, query])

  const needAttention = summaries.filter((summary) => summary.verdict === 'insecure' || summary.verdict === 'warning').length

  return (
    <section className="card overflow-hidden" aria-label="Findings by target">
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
              <X size={14} />
            </button>
          )}
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-[13px]">
          <thead className="border-b border-white/[0.08] bg-ink-950 text-xs text-fg-3">
            <tr>
              <th className="px-4 py-2 font-normal">Target</th>
              <th className="px-4 py-2 font-normal">Verdict</th>
              <th className="px-4 py-2 text-right font-normal">Insecure</th>
              <th className="px-4 py-2 text-right font-normal">Warnings</th>
              <th className="px-4 py-2 text-right font-normal">Errors</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-white/[0.06]">
            {visible.length > 0 ? (
              visible.map((summary) => <TargetRow key={summary.host} summary={summary} />)
            ) : (
              <tr>
                <td colSpan={5} className="p-8 text-center text-fg-3">
                  {query ? 'No targets match the filter' : 'No results yet'}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  )
})
