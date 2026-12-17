import { describe, expect, it } from 'vitest'
import type { ModuleResult } from '../types'
import { summarizeTargets } from './findings'

const row = (target: string, status: ModuleResult['status']): ModuleResult => ({ module: 'm', target, status, details: '-' })

describe('summarizeTargets', () => {
  it('gives each host its worst verdict and ignores informational modules', () => {
    const summaries = summarizeTargets({
      'HSTS Security Check': [row('https://a.test', 'secure'), row('https://b.test/login', 'insecure')],
      'Security Headers Check': [row('a.test', 'warning'), row('c.test', 'secure')],
      // A 404 is a fact about the host, never a finding
      'Response Code Check': [row('c.test', 'insecure')],
    })

    expect(summaries.map((summary) => [summary.host, summary.verdict])).toEqual([
      ['b.test', 'insecure'],
      ['a.test', 'warning'],
      ['c.test', 'secure'],
    ])
    expect(summaries[1].counts.warning).toBe(1)
    expect(summaries[2].findings).toHaveLength(2)
  })
})
