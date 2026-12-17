/**
 * The one place semantic color lives. Every status in the UI (module tabs,
 * status column, findings strip, scan progress) uses this dot and these colors.
 */
export const STATUS_DOT_CLASS: Record<string, string> = {
  insecure: 'bg-sev-insecure',
  failed: 'bg-sev-insecure',
  warning: 'bg-sev-warning',
  partial: 'bg-sev-warning',
  pending: 'bg-fg-3',
  secure: 'bg-sev-secure',
  valid: 'bg-sev-secure',
  done: 'bg-sev-secure',
  info: 'bg-sev-info',
  disclosure: 'bg-sev-info',
  running: 'bg-accent',
  error: 'bg-fg-3',
}

/** Info is a fact about a host, not a verdict, so it gets no dot (only a spacer, to keep labels aligned). */
const NO_DOT = new Set(['info', 'disclosure'])

export function StatusDot({ status, title }: { status: string; title?: string }) {
  if (NO_DOT.has(status.toLowerCase())) {
    return <span className="status-dot invisible" aria-hidden="true" />
  }
  return (
    <span
      className={`status-dot ${STATUS_DOT_CLASS[status.toLowerCase()] ?? 'bg-fg-3'}`}
      title={title}
      aria-hidden={title ? undefined : true}
    />
  )
}

/** "INSECURE" / "secure" / "VULNERABLE" → "Insecure" / "Secure" / "Vulnerable"; leaves codes like N/A alone. */
export function sentenceCase(text: string): string {
  if (!/^[A-Za-z][A-Za-z _-]*$/.test(text)) return text
  const lower = text.toLowerCase().replace(/_/g, ' ')
  return lower.charAt(0).toUpperCase() + lower.slice(1)
}
