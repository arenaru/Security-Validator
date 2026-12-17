import { afterEach, describe, expect, it, vi } from 'vitest'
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
  it('copies the row that was ticked while a filter is active', () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })
    render(<ResultsTable results={cookies} />)

    fireEvent.change(screen.getByPlaceholderText('Filter'), { target: { value: 'b.test' } })
    fireEvent.click(screen.getByLabelText('Select https://b.test'))
    fireEvent.click(screen.getByTitle('Salin URL yang dicentang'))

    expect(writeText).toHaveBeenCalledWith('https://b.test')
  })

  it('select-all only ticks the rows that are visible', () => {
    render(<ResultsTable results={cookies} />)
    const filter = screen.getByPlaceholderText('Filter')

    fireEvent.change(filter, { target: { value: 'b.test' } })
    fireEvent.click(screen.getByLabelText('Pilih semua baris'))
    fireEvent.change(filter, { target: { value: '' } })

    expect((screen.getByLabelText('Select https://a.test') as HTMLInputElement).checked).toBe(false)
    expect((screen.getByLabelText('Select https://b.test') as HTMLInputElement).checked).toBe(true)
  })

  it('flags and sorts a VULNERABLE row as insecure', () => {
    render(<ResultsTable results={cookies} />)
    expect(screen.queryByTitle('Ada temuan insecure')).not.toBeNull()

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
})
