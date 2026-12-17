import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import App from './App'
import { ApiError, scanApi } from './api/client'
import type { ScanStatusResponse } from './types'

const finishedWithoutResults: ScanStatusResponse = {
  scanId: 'abc', status: 'done', createdAt: '', updatedAt: '', targets: ['down.test'], modules: ['m'],
  progress: { completedModules: 1, totalModules: 1, percent: 100, completedBatches: 1, totalBatches: 1 },
  results: {}, errors: [], skippedTargets: [{ target: 'down.test', reason: 'unreachable' }],
}

beforeEach(() => {
  vi.spyOn(scanApi, 'createScan').mockResolvedValue({ scanId: 'abc', status: 'pending', createdAt: '', message: '' })
})
afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

function startScan() {
  render(<App />)
  fireEvent.change(screen.getByLabelText('Target'), { target: { value: 'down.test' } })
  fireEvent.click(screen.getByRole('button', { name: /Start security scan/ }))
}

const twoModulesDone: ScanStatusResponse = {
  ...finishedWithoutResults, skippedTargets: [], modules: ['HSTS Security Check', 'Security Headers Check'],
  results: {
    'HSTS Security Check': [{ module: 'HSTS Security Check', target: 'https://down.test', status: 'insecure', details: 'HSTS missing' }],
    'Security Headers Check': [{ module: 'Security Headers Check', target: 'https://down.test', status: 'secure', details: '-' }],
  },
}

const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

describe('App', () => {
  it('explains a scan that finished with no results', async () => {
    vi.spyOn(scanApi, 'getScanStatus').mockResolvedValue(finishedWithoutResults)
    startScan()

    expect(await screen.findByText('down.test:', {}, { timeout: 3000 })).toBeTruthy()
  })

  it('stops polling and says why when the scan no longer exists', async () => {
    const poll = vi.spyOn(scanApi, 'getScanStatus').mockRejectedValue(new ApiError('missing', 404))
    startScan()

    expect(await screen.findByText(/Scan not found on the server/, {}, { timeout: 3000 })).toBeTruthy()
    await wait(1500)
    expect(poll).toHaveBeenCalledTimes(1)
  })

  it('asks before abandoning a running scan', async () => {
    vi.spyOn(scanApi, 'getScanStatus').mockReturnValue(new Promise(() => {}))
    const confirm = vi.fn().mockReturnValue(false)
    vi.stubGlobal('confirm', confirm)
    startScan()

    fireEvent.click(await screen.findByRole('button', { name: /New scan/ }))

    expect(confirm).toHaveBeenCalled()
    expect(screen.queryByText('1 target scanned')).not.toBeNull()
    vi.unstubAllGlobals()
  })

  it('cancels the server scan when a running scan is abandoned', async () => {
    vi.spyOn(scanApi, 'getScanStatus').mockReturnValue(new Promise(() => {}))
    const cancel = vi.spyOn(scanApi, 'cancelScan').mockResolvedValue()
    vi.stubGlobal('confirm', vi.fn().mockReturnValue(true))
    startScan()

    fireEvent.click(await screen.findByRole('button', { name: /New scan/ }))

    expect(cancel).toHaveBeenCalledWith('abc')
    vi.unstubAllGlobals()
  })

  it('polls without results while running and fetches them only when progress moves', async () => {
    const running: ScanStatusResponse = { ...finishedWithoutResults, status: 'running', skippedTargets: [],
      progress: { ...finishedWithoutResults.progress, completedModules: 0, percent: 0, completedBatches: 0 } }
    const poll = vi.spyOn(scanApi, 'getScanStatus').mockResolvedValue(running)
    startScan()

    await wait(2600)
    const withResults = poll.mock.calls.filter(([, options]) => options?.includeResults)
    const light = poll.mock.calls.filter(([, options]) => options?.includeResults === false)
    expect(light.length).toBeGreaterThanOrEqual(2)
    // Progress never moved, so results were fetched once
    expect(withResults).toHaveLength(1)
  })

  it('shows why the scan cannot start next to the field instead of disabling the button', () => {
    render(<App />)
    const start = screen.getByRole('button', { name: /Start security scan/ })
    expect((start as HTMLButtonElement).disabled).toBe(false)

    fireEvent.click(start)

    expect(screen.getByRole('alert').textContent).toMatch(/Add at least one domain or URL/)
    expect(document.activeElement).toBe(screen.getByLabelText('Target'))
  })

  it('flags lines the server would skip before the scan starts', () => {
    render(<App />)
    fireEvent.change(screen.getByLabelText('Target'), { target: { value: 'example.com\nexample.com:8443' } })

    expect(screen.getByText("1 line won't be scanned")).toBeTruthy()
    expect(screen.getByText('example.com:8443')).toBeTruthy()
  })

  it('opens finished results grouped by target', async () => {
    vi.spyOn(scanApi, 'getScanStatus').mockResolvedValue(twoModulesDone)
    startScan()

    fireEvent.click(await screen.findByRole('button', { name: /down\.test/ }, { timeout: 3000 }))
    expect(within(screen.getByRole('region', { name: 'down.test' })).getByText('HSTS missing')).toBeTruthy()
    expect(screen.getByRole('heading', { level: 2 }).textContent).toBe('By target')
    expect(document.title).toBe('Done · SecVal')
  })

  it('lists the scanned modules in the sidebar and opens one as a table', async () => {
    vi.spyOn(scanApi, 'getScanStatus').mockResolvedValue(twoModulesDone)
    startScan()

    // The status dot is colour only; the row says it in words
    const hsts = await screen.findByRole('button', { name: /HSTS.*has insecure findings/ }, { timeout: 3000 })
    fireEvent.click(hsts)

    const heading = screen.getByRole('heading', { level: 2 })
    expect(heading.textContent).toBe('HSTS Security Check')
    expect(document.activeElement).toBe(heading)
    expect(hsts.getAttribute('aria-current')).toBe('true')
    expect(screen.getByRole('region', { name: 'HSTS Security Check results' })).toBeTruthy()
    // Short lists get no filter box
    expect(screen.queryByLabelText('Filter modules')).toBeNull()
  })

  it('groups problems by issue', async () => {
    vi.spyOn(scanApi, 'getScanStatus').mockResolvedValue(twoModulesDone)
    startScan()

    await screen.findByRole('region', { name: 'down.test' }, { timeout: 3000 })
    fireEvent.click(screen.getByRole('button', { name: /By issue/ }))
    expect(screen.getByRole('heading', { name: /Insecure/ })).toBeTruthy()
    expect(screen.getByRole('button', { name: /HSTS Security Check.*1 host/ })).toBeTruthy()
  })

  it('opens a one-module scan straight on its table, without a view switch', async () => {
    vi.spyOn(scanApi, 'getScanStatus').mockResolvedValue({ ...twoModulesDone, modules: ['HSTS Security Check'] })
    startScan()

    expect(await screen.findByRole('region', { name: 'HSTS Security Check results' }, { timeout: 3000 })).toBeTruthy()
    expect(screen.queryByRole('button', { name: /By issue/ })).toBeNull()
  })
})
