import type { ModuleResult } from '../types'
import { INFORMATIONAL_MODULES, SEVERITY_ORDER, detailOf, hostOf, sortModuleNames, type Severity } from './findings'

export interface IssueHost {
  host: string
  /** Empty when the issue title already says everything (e.g. one missing header). */
  detail: string
}

export interface IssueGroup {
  key: string
  title: string
  module: string
  status: Severity
  hosts: IssueHost[]
}

export interface IssueSummary {
  groups: IssueGroup[]
  /** Rows that passed; listed as a count, not as issues. */
  passed: number
}

/** One row can raise several issues: the headers check names every missing header. */
function issuesOf(module: string, item: ModuleResult): { title: string; detail: string }[] {
  const missing = item.raw?.['Missing Headers']
  if (
    module === 'Security Headers Check' &&
    typeof missing === 'string' &&
    missing.trim() &&
    missing.trim() !== '-' &&
    !missing.startsWith('None')
  ) {
    return missing
      .split(',')
      .map((header) => header.trim())
      .filter(Boolean)
      .map((header) => ({ title: `Missing ${header}`, detail: '' }))
  }
  const title = typeof item.vuln_name === 'string' && item.vuln_name.trim() ? item.vuln_name.trim() : module
  return [{ title, detail: detailOf(item) }]
}

/**
 * Every problem across modules, grouped by what it is rather than where it
 * was found: "Missing Content-Security-Policy, 14 hosts". Informational
 * modules are facts about a host, not issues, so they stay out.
 */
export function groupIssues(results: Record<string, ModuleResult[]>): IssueSummary {
  const groups = new Map<string, IssueGroup>()
  let passed = 0

  for (const module of sortModuleNames(Object.keys(results))) {
    if (INFORMATIONAL_MODULES.has(module)) continue
    for (const item of results[module] ?? []) {
      if (item.status === 'secure') {
        passed += 1
        continue
      }
      const host = hostOf(item)
      for (const { title, detail } of issuesOf(module, item)) {
        const key = `${item.status}|${module}|${title}`
        let group = groups.get(key)
        if (!group) {
          group = { key, title, module, status: item.status, hosts: [] }
          groups.set(key, group)
        }
        if (!group.hosts.some((entry) => entry.host === host)) group.hosts.push({ host, detail })
      }
    }
  }

  const rank = (severity: Severity) => SEVERITY_ORDER.indexOf(severity)
  const sorted = [...groups.values()].sort(
    (a, b) => rank(a.status) - rank(b.status) || b.hosts.length - a.hosts.length || a.title.localeCompare(b.title),
  )
  for (const group of sorted) group.hosts.sort((a, b) => a.host.localeCompare(b.host))
  return { groups: sorted, passed }
}
