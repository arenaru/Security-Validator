import { afterEach, describe, expect, it } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { ResultsTable } from './ResultsTable'
import type { ModuleResult } from '../types'

afterEach(cleanup)

function row(url: string, status: ModuleResult['status'], raw: Record<string, unknown>): ModuleResult {
  return { module: 'm', target: url, status, details: '-', raw: { url, ...raw } }
}

const cookies = {
  'Cookie Secure Flag': [
    row('https://a.test', 'insecure', { status: 'VULNERABLE' }),
    row('https://b.test', 'secure', { status: 'SAFE' }),
  ],
}

const urlsInOrder = () =>
  screen.getAllByRole('link').map((link) => link.textContent)

describe('ResultsTable', () => {
  it('flags and sorts a VULNERABLE row as insecure', () => {
    render(<ResultsTable results={cookies} />)
    expect(screen.getByRole('tab', { name: /has insecure findings/ })).toBeTruthy()

    fireEvent.click(screen.getByRole('button', { name: 'Status' }))
    expect(urlsInOrder()).toEqual(['https://b.test', 'https://a.test'])
  })

  it('sorts missing status codes last', () => {
    const codes = [404, 'N/A', 200].map((code) =>
      row(`https://${code === 'N/A' ? 'na' : code}.test`, 'info', { 'Status Code': code }))
    render(<ResultsTable results={{ 'Response Code Check': codes }} />)

    fireEvent.click(screen.getByRole('button', { name: 'Status Code' }))
    expect(urlsInOrder()).toEqual(['https://200.test', 'https://404.test', 'https://na.test'])
  })

  it('labels rows with one severity vocabulary and keeps the module word as a tooltip', () => {
    render(<ResultsTable results={cookies} />)
    expect(screen.getByTitle('Reported as: Vulnerable').textContent).toBe('Insecure')
  })

  it('moves between module tabs with the arrow keys', () => {
    const results = {
      'Cookie Secure Flag': cookies['Cookie Secure Flag'],
      'HSTS Security Check': [row('https://c.test', 'secure', { Status: 'SECURE' })],
    }
    render(<ResultsTable results={results} />)
    const first = screen.getByRole('tab', { name: /HSTS Security Check/ })
    // Form order, not finish order: HSTS comes before the cookie checks
    expect(first.getAttribute('aria-selected')).toBe('true')

    fireEvent.keyDown(first, { key: 'ArrowRight' })

    const second = screen.getByRole('tab', { name: /Cookie Secure Flag/ })
    expect(second.getAttribute('aria-selected')).toBe('true')
    expect(document.activeElement).toBe(second)
    expect(second.getAttribute('tabindex')).toBe('0')
    expect(first.getAttribute('tabindex')).toBe('-1')
  })
})
