import { describe, expect, it } from 'vitest'
import { checkTargets } from './targets'

describe('checkTargets', () => {
  it('keeps valid lines and explains the rest', () => {
    const { targets, rejected } = checkTargets(
      ['example.com', 'https://api.example.com/path', 'app.example.com:8443', 'ftp://example.org', 'not a host', 'EXAMPLE.com/', ''].join('\n'),
    )
    expect(targets).toEqual(['example.com', 'https://api.example.com/path'])
    expect(rejected.map((entry) => [entry.line, entry.reason.split(';')[0].split(',')[0]])).toEqual([
      ['app.example.com:8443', 'has a port'],
      ['ftp://example.org', 'ftp:// is not supported'],
      ['not a host', 'not a valid domain'],
      ['EXAMPLE.com/', 'duplicate'],
    ])
  })

  it('accepts IPv4 and URLs with a port-like path segment', () => {
    expect(checkTargets('10.0.0.5\nhttps://example.com/a:b').rejected).toEqual([])
  })
})
