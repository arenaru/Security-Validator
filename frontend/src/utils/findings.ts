import type { ModuleResult } from '../types'
import { MODULE_NAMES } from '../types'
import { normalizeHost } from './targetImport/normalize'

export type Severity = ModuleResult['status']

/** Worst first. Used for verdicts and for ordering findings. */
export const SEVERITY_ORDER: Severity[] = ['insecure', 'warning', 'error', 'info', 'secure']

export const SEVERITY_LABEL: Record<Severity, string> = {
  insecure: 'Insecure',
  warning: 'Warning',
  error: 'Error',
  info: 'Info',
  secure: 'Secure',
}

// Same list as the backend's INFORMATIONAL_MODULES: facts about a host, never a verdict
export const INFORMATIONAL_MODULES = new Set(['Response Code Check', 'IP Country Lookup'])

const MODULE_RANK = new Map<string, number>(MODULE_NAMES.map((name, index) => [name, index]))

/** Module names in the order the scan form lists them, unknown names last. */
export function sortModuleNames(names: string[]): string[] {
  return [...names].sort((a, b) => (MODULE_RANK.get(a) ?? 99) - (MODULE_RANK.get(b) ?? 99))
}

export function hostOf(item: ModuleResult): string {
  const raw = item.target || String(item.raw?.URL ?? item.raw?.url ?? item.raw?.target ?? '')
  return normalizeHost(raw) ?? (raw.trim() || '-')
}

function missingHeaders(value: unknown): string | undefined {
  if (!value || value === '-') return undefined
  // The headers check writes "None (All Found)" when nothing is missing
  return String(value).startsWith('None') ? 'All security headers present' : `Missing: ${value}`
}

/** The most useful one-line explanation a row has. */
export function detailOf(item: ModuleResult): string {
  const raw = item.raw ?? {}
  const candidates = [
    item.details,
    missingHeaders(raw['Missing Headers']),
    raw.finding,
    raw.Message ?? raw.message,
  ]
  for (const value of candidates) {
    if (value !== undefined && value !== null && String(value).trim() && String(value) !== '-') return String(value)
  }
  return '-'
}

export interface Finding {
  module: string
  item: ModuleResult
}

export interface TargetSummary {
  host: string
  verdict: Severity
  counts: Record<Severity, number>
  /** Every row for this host, worst first, then in module order. */
  findings: Finding[]
}

function emptyCounts(): Record<Severity, number> {
  return { insecure: 0, warning: 0, error: 0, info: 0, secure: 0 }
}

/**
 * One summary per host across all modules. The verdict comes from
 * non-informational modules only, like the backend's domain verdict.
 */
export function summarizeTargets(results: Record<string, ModuleResult[]>): TargetSummary[] {
  const byHost = new Map<string, TargetSummary>()

  for (const module of sortModuleNames(Object.keys(results))) {
    for (const item of results[module] ?? []) {
      const host = hostOf(item)
      let summary = byHost.get(host)
      if (!summary) {
        summary = { host, verdict: 'info', counts: emptyCounts(), findings: [] }
        byHost.set(host, summary)
      }
      summary.findings.push({ module, item })
      if (!INFORMATIONAL_MODULES.has(module)) summary.counts[item.status] += 1
    }
  }

  const rank = (severity: Severity) => SEVERITY_ORDER.indexOf(severity)
  const summaries = [...byHost.values()]
  for (const summary of summaries) {
    // Secure beats a lone error: if some checks passed and none found a problem, say so
    const verdictOrder: Severity[] = ['insecure', 'warning', 'secure', 'error']
    summary.verdict = verdictOrder.find((severity) => summary.counts[severity] > 0) ?? 'info'
    summary.findings.sort((a, b) => rank(a.item.status) - rank(b.item.status))
  }
  return summaries.sort((a, b) => rank(a.verdict) - rank(b.verdict) || a.host.localeCompare(b.host))
}
