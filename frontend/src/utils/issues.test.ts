import { describe, expect, it } from 'vitest'
import { groupIssues } from './issues'
import type { ModuleResult } from '../types'

function row(module: string, target: string, status: ModuleResult['status'], extra: Partial<ModuleResult> = {}): ModuleResult {
  return { module, target, status, details: '-', ...extra }
}

describe('groupIssues', () => {
  it('names each missing header as its own issue across hosts', () => {
    const { groups } = groupIssues({
      'Security Headers Check': [
        row('Security Headers Check', 'https://a.test', 'insecure', { raw: { 'Missing Headers': 'Content-Security-Policy, X-Frame-Options' } }),
        row('Security Headers Check', 'https://b.test', 'insecure', { raw: { 'Missing Headers': 'Content-Security-Policy' } }),
      ],
    })

    expect(groups.map((group) => [group.title, group.hosts.map((entry) => entry.host)])).toEqual([
      ['Missing Content-Security-Policy', ['a.test', 'b.test']],
      ['Missing X-Frame-Options', ['a.test']],
    ])
  })

  it('orders by severity, counts passes, and leaves informational modules out', () => {
    const { groups, passed } = groupIssues({
      'HSTS Security Check': [
        row('HSTS Security Check', 'a.test', 'warning', { details: 'short max-age' }),
        row('HSTS Security Check', 'b.test', 'secure'),
      ],
      'TLS 1.0 Detection': [row('TLS 1.0 Detection', 'a.test', 'insecure', { vuln_name: 'TLS 1.0 enabled' })],
      'Response Code Check': [row('Response Code Check', 'a.test', 'info')],
    })

    expect(groups.map((group) => [group.status, group.title])).toEqual([
      ['insecure', 'TLS 1.0 enabled'],
      ['warning', 'HSTS Security Check'],
    ])
    expect(groups[1].hosts).toEqual([{ host: 'a.test', detail: 'short max-age' }])
    expect(passed).toBe(1)
  })
})
