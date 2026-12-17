import { memo, useMemo, useState } from 'react'
import { ChevronRight } from 'lucide-react'
import type { ModuleResult } from '../types'
import type { Severity } from '../utils/findings'
import { groupIssues, type IssueGroup } from '../utils/issues'
import { plural } from '../utils/plural'
import { StatusDot } from './StatusDot'

interface IssueViewProps {
  results: Record<string, ModuleResult[]>
}

const SECTIONS: { status: Severity; label: string }[] = [
  { status: 'insecure', label: 'Insecure' },
  { status: 'warning', label: 'Warnings' },
  { status: 'error', label: "Couldn't check" },
  { status: 'info', label: 'Info' },
]

function IssueRow({ group }: { group: IssueGroup }) {
  const [open, setOpen] = useState(false)
  const panelId = `issue-${group.key.replace(/[^a-z0-9]+/gi, '-').toLowerCase()}`
  // The module name only adds something when the issue has its own title
  const showModule = group.title !== group.module

  return (
    <li>
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        aria-expanded={open}
        aria-controls={panelId}
        className="focus-ring grid w-full grid-cols-[auto_1fr_auto] items-center gap-3 px-4 py-3 text-left transition-colors duration-150 ease-out hover:bg-white/[0.02]"
      >
        <ChevronRight
          size={14}
          className={`text-fg-3 transition-transform duration-150 ease-out motion-reduce:transition-none ${open ? 'rotate-90' : ''}`}
          aria-hidden="true"
        />
        <span className="min-w-0">
          <span className="block text-[13px] text-fg break-words">{group.title}</span>
          {showModule && <span className="block text-xs text-fg-3">{group.module}</span>}
        </span>
        <span className="font-mono text-xs text-fg-2 tabular-nums whitespace-nowrap">{plural(group.hosts.length, 'host')}</span>
      </button>
      {open && (
        <ul id={panelId} className="mx-4 mb-3 divide-y divide-white/[0.06] rounded-lg border border-white/[0.08] bg-ink-950">
          {group.hosts.map((entry) => (
            <li key={entry.host} className="grid gap-1 px-3 py-2 text-xs sm:grid-cols-[minmax(10rem,16rem)_1fr] sm:gap-3">
              <span className="font-mono text-fg break-all">{entry.host}</span>
              {entry.detail && entry.detail !== '-' && <span className="text-fg-2 break-words">{entry.detail}</span>}
            </li>
          ))}
        </ul>
      )}
    </li>
  )
}

/** Every problem in the scan grouped by what it is, most severe first. */
export const IssueView = memo(function IssueView({ results }: IssueViewProps) {
  const { groups, passed } = useMemo(() => groupIssues(results), [results])

  if (groups.length === 0) {
    return (
      <div className="card p-8 text-center text-[13px] text-fg-2">
        No problems found{passed > 0 ? `; ${plural(passed, 'check')} passed` : ''}.
      </div>
    )
  }

  return (
    <div className="space-y-6">
      {SECTIONS.map(({ status, label }) => {
        const list = groups.filter((group) => group.status === status)
        if (list.length === 0) return null
        const headingId = `issues-${status}`
        return (
          <section key={status} aria-labelledby={headingId} className="space-y-2">
            <h3 id={headingId} className="flex items-center gap-2 text-[13px] font-medium text-fg">
              <StatusDot status={status} />
              {label}
              <span className="font-mono text-xs font-normal text-fg-3 tabular-nums">{list.length}</span>
            </h3>
            <ul className="card divide-y divide-white/[0.06] overflow-hidden">
              {list.map((group) => (
                <IssueRow key={group.key} group={group} />
              ))}
            </ul>
          </section>
        )
      })}
      {passed > 0 && <p className="text-xs text-fg-3">{plural(passed, 'check')} passed</p>}
    </div>
  )
})
