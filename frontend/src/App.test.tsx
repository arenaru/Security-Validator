import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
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
  fireEvent.click(screen.getByRole('button', { name: /Mulai uji keamanan/ }))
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

    expect(await screen.findByText(/Scan tidak ditemukan di server/, {}, { timeout: 3000 })).toBeTruthy()
    await wait(1500)
    expect(poll).toHaveBeenCalledTimes(1)
  })

  it('asks before abandoning a running scan', async () => {
    vi.spyOn(scanApi, 'getScanStatus').mockReturnValue(new Promise(() => {}))
    const confirm = vi.fn().mockReturnValue(false)
    vi.stubGlobal('confirm', confirm)
    startScan()

    fireEvent.click(await screen.findByRole('button', { name: /Scan baru/ }))

    expect(confirm).toHaveBeenCalled()
    expect(screen.queryByText('1 target dipindai')).not.toBeNull()
    vi.unstubAllGlobals()
  })

  it('cancels the server scan when a running scan is abandoned', async () => {
    vi.spyOn(scanApi, 'getScanStatus').mockReturnValue(new Promise(() => {}))
    const cancel = vi.spyOn(scanApi, 'cancelScan').mockResolvedValue()
    vi.stubGlobal('confirm', vi.fn().mockReturnValue(true))
    startScan()

    fireEvent.click(await screen.findByRole('button', { name: /Scan baru/ }))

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

  it('keeps the Excel download off for a failed scan', async () => {
    const failed: ScanStatusResponse = {
      ...finishedWithoutResults, status: 'failed', skippedTargets: [],
      results: { HSTS: [{ module: 'HSTS', target: 'a', status: 'secure', details: '', raw: {} }] } as unknown as ScanStatusResponse['results'],
    }
    vi.spyOn(scanApi, 'getScanStatus').mockResolvedValue(failed)
    startScan()

    const download = await screen.findByRole('button', { name: /Unduh Excel/ }, { timeout: 3000 })
    expect((download as HTMLButtonElement).disabled).toBe(true)
  })
})
