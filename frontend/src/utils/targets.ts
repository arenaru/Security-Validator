import { normalizeHost } from './targetImport/normalize'

export interface RejectedLine {
  line: string
  reason: string
}

export interface TargetCheck {
  /** Lines that will be sent, trimmed, in input order, first occurrence only. */
  targets: string[]
  /** Lines the server would skip anyway, with the reason, so the user can fix them first. */
  rejected: RejectedLine[]
}

const SCHEME_RE = /^([a-z][a-z0-9+.-]*):\/\//i

/** The port in host:port or scheme://user@host:port/path, if any (IPv6 literals are rejected later anyway). */
function portOf(line: string): string | undefined {
  const authority = line.replace(SCHEME_RE, '').split(/[/?#]/, 1)[0]
  const host = authority.slice(authority.lastIndexOf('@') + 1)
  return /:(\d*)$/.exec(host)?.[1]
}

/**
 * Mirror the backend's target checks so problems show while typing instead of
 * as "skipped" after the scan starts. The backend stays the authority (it also
 * blocks private networks, which depends on server configuration).
 */
export function checkTargets(input: string): TargetCheck {
  const targets: string[] = []
  const rejected: RejectedLine[] = []
  const seen = new Set<string>()

  for (const raw of input.split(/\r?\n/)) {
    const line = raw.trim()
    if (!line) continue

    const scheme = SCHEME_RE.exec(line)?.[1]?.toLowerCase()
    if (scheme && scheme !== 'http' && scheme !== 'https') {
      rejected.push({ line, reason: `${scheme}:// is not supported, use http or https` })
      continue
    }

    const port = portOf(line)
    if (port !== undefined) {
      rejected.push({ line, reason: 'has a port; scans always use 443 and 80, remove the port' })
      continue
    }

    const host = normalizeHost(line)
    if (!host) {
      rejected.push({ line, reason: 'not a valid domain, URL or IPv4 address' })
      continue
    }

    // Same rule as the server: case and a trailing slash don't make a new target
    const key = line.toLowerCase().replace(/\/+$/, '')
    if (seen.has(key)) {
      rejected.push({ line, reason: 'duplicate' })
      continue
    }
    seen.add(key)
    targets.push(line)
  }

  return { targets, rejected }
}
