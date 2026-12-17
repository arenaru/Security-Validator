import type { ModuleResult } from '../types'
import { SEVERITY_LABEL, detailOf, hostOf, sortModuleNames, summarizeTargets } from '../utils/findings'

interface PrintReportProps {
  results: Record<string, ModuleResult[]>
  scanId?: string
}

/**
 * Print-only version of the results: every module, light page, no scrolling
 * containers. The interactive view only renders one module and is hidden in print.
 */
export function PrintReport({ results, scanId }: PrintReportProps) {
  const summaries = summarizeTargets(results)
  const cell = 'border border-neutral-300 px-2 py-1 align-top'

  return (
    <div className="hidden print:block text-[11px] text-black">
      <h2 className="mb-1 text-lg font-semibold">SecVal scan report</h2>
      <p className="mb-4 text-neutral-600">
        {scanId ? `Scan ${scanId.slice(0, 8)} · ` : ''}
        {new Date().toLocaleString()}
      </p>

      <h3 className="mb-2 text-sm font-semibold">By target</h3>
      <table className="mb-6 w-full border-collapse">
        <thead>
          <tr className="bg-neutral-100 text-left">
            <th className={cell}>Target</th>
            <th className={cell}>Verdict</th>
            <th className={cell}>Insecure</th>
            <th className={cell}>Warnings</th>
            <th className={cell}>Errors</th>
          </tr>
        </thead>
        <tbody>
          {summaries.map((summary) => (
            <tr key={summary.host} className="break-inside-avoid">
              <td className={`${cell} font-mono`}>{summary.host}</td>
              <td className={cell}>{SEVERITY_LABEL[summary.verdict]}</td>
              <td className={cell}>{summary.counts.insecure}</td>
              <td className={cell}>{summary.counts.warning}</td>
              <td className={cell}>{summary.counts.error}</td>
            </tr>
          ))}
        </tbody>
      </table>

      {sortModuleNames(Object.keys(results)).map((module) => (
        <section key={module} className="mb-6">
          <h3 className="mb-2 text-sm font-semibold">{module}</h3>
          <table className="w-full border-collapse">
            <thead>
              <tr className="bg-neutral-100 text-left">
                <th className={`${cell} w-1/4`}>Target</th>
                <th className={`${cell} w-20`}>Status</th>
                <th className={cell}>Detail</th>
              </tr>
            </thead>
            <tbody>
              {(results[module] ?? []).map((item, index) => (
                <tr key={index} className="break-inside-avoid">
                  <td className={`${cell} font-mono break-all`}>{hostOf(item)}</td>
                  <td className={cell}>{SEVERITY_LABEL[item.status]}</td>
                  <td className={`${cell} break-words`}>{detailOf(item)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      ))}
    </div>
  )
}
