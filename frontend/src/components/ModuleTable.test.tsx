import { afterEach, describe, expect, it } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { ModuleTable } from './ModuleTable'
import type { ModuleResult } from '../types'

afterEach(cleanup)

function row(url: string, status: ModuleResult['status'], raw: Record<string, unknown>): ModuleResult {
  return { module: 'm', target: url, status, details: '-', raw: { url, ...raw } }
}

const cookieRows = [
  row('https://a.test', 'insecure', { status: 'VULNERABLE' }),
  row('https://b.test', 'secure', { status: 'SAFE' }),
]

const urlsInOrder = () =>
  screen.getAllByRole('link').map((link) => link.textContent)

describe('ModuleTable', () => {
  it('sorts a VULNERABLE row as insecure', () => {
    render(<ModuleTable moduleName="Cookie Secure Flag" items={cookieRows} />)

    fireEvent.click(screen.getByRole('button', { name: 'Status' }))
    expect(urlsInOrder()).toEqual(['https://b.test', 'https://a.test'])
  })

  it('sorts missing status codes last', () => {
    const codes = [404, 'N/A', 200].map((code) =>
      row(`https://${code === 'N/A' ? 'na' : code}.test`, 'info', { 'Status Code': code }))
    render(<ModuleTable moduleName="Response Code Check" items={codes} />)

    fireEvent.click(screen.getByRole('button', { name: 'Status Code' }))
    expect(urlsInOrder()).toEqual(['https://200.test', 'https://404.test', 'https://na.test'])
  })

  it('labels rows with one severity vocabulary and keeps the module word as a tooltip', () => {
    render(<ModuleTable moduleName="Cookie Secure Flag" items={cookieRows} />)
    expect(screen.getByTitle('Reported as: Vulnerable').textContent).toBe('Insecure')
  })

  it('filters rows by URL', () => {
    render(<ModuleTable moduleName="Cookie Secure Flag" items={cookieRows} />)
    fireEvent.change(screen.getByLabelText('Filter table'), { target: { value: 'b.test' } })
    expect(urlsInOrder()).toEqual(['https://b.test'])
  })
})
