import { useState, useId, useRef } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cookie,
  Globe,
  Loader2,
  Lock,
  RotateCcw,
  Server,
  Trash2,
  Upload,
} from 'lucide-react'
import {
  MODULE_CATEGORIES,
  MODULE_NAMES,
  SCAN_PRESETS,
  type ScanPreset,
} from '../types'
import {
  ACCEPTED_FILE_TYPES,
  MAX_TARGETS_PER_SCAN,
  TARGET_BATCH_SIZE,
  TargetImportError,
  importTargetsFromFile,
  type ImportResult,
  type SkippedEntry,
  type SkipReason,
} from '../utils/targetImport'

interface ImportStatus {
  tone: 'success' | 'warning' | 'error'
  message: string
  skipped?: SkippedEntry[]
}

const SKIP_LABELS: Record<SkipReason, string> = {
  duplicate: 'Duplikat',
  status: 'Status tidak aktif',
  group: 'Baris grup / apex',
  reference: 'Situs referensi',
  invalid: 'Bukan host valid',
}

/** Max entries listed per skip reason; the rest are summarized as "+N lainnya". */
const MAX_SKIPPED_SHOWN = 20

/** Build the status line shown under the textarea after a file import. */
function describeImport(fileName: string, result: ImportResult): ImportStatus {
  if (result.hosts.length === 0) {
    return { tone: 'error', message: `Tidak ada target yang ditemukan di ${fileName}.`, skipped: result.skipped }
  }

  let message = `${result.hosts.length} target diimpor dari ${result.format.label}.`
  const warnings: string[] = []
  if (result.isGeneric) warnings.push('Target dideteksi otomatis, mohon periksa daftar sebelum scan.')
  if (result.exceedsLimit) warnings.push(`Melebihi batas ${MAX_TARGETS_PER_SCAN} target per scan.`)
  else if (result.hosts.length > TARGET_BATCH_SIZE) {
    const batches = Math.ceil(result.hosts.length / TARGET_BATCH_SIZE)
    warnings.push(`Akan diproses bertahap dalam ${batches} batch (${TARGET_BATCH_SIZE} target per batch).`)
  }
  if (warnings.length) message += ` ${warnings.join(' ')}`

  return { tone: warnings.length ? 'warning' : 'success', message, skipped: result.skipped }
}

/** Collapsible list of entries that were found in the file but not imported, grouped by reason. */
function SkippedList({ entries }: { entries: SkippedEntry[] }) {
  const groups = new Map<SkipReason, SkippedEntry[]>()
  for (const entry of entries) groups.set(entry.reason, [...(groups.get(entry.reason) ?? []), entry])

  return (
    <details className="text-xs text-fg-2 mt-2">
      <summary className="cursor-pointer rounded hover:text-fg focus-ring">Lihat {entries.length} entri yang dilewati</summary>
      <dl className="mt-2 space-y-2 pl-3 border-l border-white/[0.08]">
        {[...groups].map(([reason, items]) => (
          <div key={reason}>
            <dt className="font-medium text-fg">
              {SKIP_LABELS[reason]} <span className="font-mono text-fg-3 tabular-nums">{items.length}</span>
            </dt>
            <dd className="font-mono break-all text-fg-3">
              {items
                .slice(0, MAX_SKIPPED_SHOWN)
                .map(item => (item.detail ? `${item.value} (${item.detail})` : item.value))
                .join(', ')}
              {items.length > MAX_SKIPPED_SHOWN && ` +${items.length - MAX_SKIPPED_SHOWN} lainnya`}
            </dd>
          </div>
        ))}
      </dl>
    </details>
  )
}

function describeImportError(error: unknown): string {
  if (error instanceof TargetImportError) {
    if (error.code === 'too-large') return 'File terlalu besar (maksimal 50 MB).'
    if (error.code === 'binary') return 'File biner (mis. PDF) belum didukung. Gunakan ekspor HTML, XML, JSON, CSV, TXT, atau DOCX.'
  }
  return 'Gagal membaca file.'
}

interface ScanFormProps {
  onSubmit: (targets: string[], modules: string[]) => void
  isLoading: boolean
  isScanning?: boolean
  hasResults?: boolean
  // What the server accepted for the current scan (after dedupe and validation)
  scanTargets?: string[]
  scanModuleCount?: number
  onResetScan?: () => void
}

export function ScanForm({
  onSubmit,
  isLoading,
  isScanning = false,
  hasResults = false,
  scanTargets,
  scanModuleCount,
  onResetScan,
}: ScanFormProps) {
  const [targetsInput, setTargetsInput] = useState('')
  // Default to Full Audit (all modules selected)
  const [selectedModules, setSelectedModules] = useState<string[]>([...MODULE_NAMES])
  const [collapsed, setCollapsed] = useState(false)
  const [activePreset, setActivePreset] = useState<string>('full')

  const [importStatus, setImportStatus] = useState<ImportStatus | null>(null)
  const [isImporting, setIsImporting] = useState(false)
  const fileInputRef = useRef<HTMLInputElement>(null)

  const formId = useId()
  const fileInputId = `${formId}-file`
  const importStatusId = `${formId}-import-status`

  const validTargets = targetsInput
    .split(/\r?\n/)
    .map(t => t.trim())
    .filter(Boolean)

  const detectActivePreset = (modules: string[]): string => {
    if (modules.length === MODULE_NAMES.length) return 'full'
    const matchedCategory = MODULE_CATEGORIES.find(
      cat => modules.length === cat.modules.length && cat.modules.every(m => modules.includes(m))
    )
    return matchedCategory ? matchedCategory.id : 'custom'
  }

  const handleApplyPreset = (preset: ScanPreset) => {
    setActivePreset(preset.id)
    setSelectedModules([...preset.modules])
  }

  const handleModuleToggle = (module: string) => {
    setSelectedModules(prev => {
      const next = prev.includes(module) ? prev.filter(m => m !== module) : [...prev, module]
      setActivePreset(detectActivePreset(next))
      return next
    })
  }

  const handleCategoryToggle = (categoryModules: readonly string[]) => {
    const allSelected = categoryModules.every(m => selectedModules.includes(m))
    let next: string[]
    if (allSelected) {
      next = selectedModules.filter(m => !categoryModules.includes(m))
    } else {
      next = Array.from(new Set([...selectedModules, ...categoryModules]))
    }
    setActivePreset(detectActivePreset(next))
    setSelectedModules(next)
  }

  const handleLoadSample = () => {
    // Reserved names only (RFC 2606): the demo must never probe a real third party
    setTargetsInput('example.com\nexample.org')
    setImportStatus(null)
  }

  const handleClearTargets = () => {
    setTargetsInput('')
    setImportStatus(null)
  }

  const handleImportFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const input = e.currentTarget
    const file = input.files?.[0]
    // Reset so selecting the same file again still triggers onChange
    input.value = ''
    if (!file) return

    setIsImporting(true)
    try {
      const result = await importTargetsFromFile(file)
      // Import replaces the current list; the user reviews it and starts the scan manually
      if (result.hosts.length > 0) setTargetsInput(result.hosts.join('\n'))
      setImportStatus(describeImport(file.name, result))
    } catch (error) {
      setImportStatus({ tone: 'error', message: describeImportError(error) })
    } finally {
      setIsImporting(false)
    }
  }

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()

    if (!validTargets.length) {
      alert('Silakan masukkan minimal 1 target domain atau URL')
      return
    }

    if (!selectedModules.length) {
      alert('Silakan pilih minimal 1 modul pemeriksaan keamanan')
      return
    }

    // Auto collapse form when scan starts
    setCollapsed(true)
    onSubmit(validTargets, selectedModules)
  }

  const CATEGORY_ICON: Record<string, typeof Lock> = {
    'ssl-tls': Lock,
    'web-headers': Globe,
    cookies: Cookie,
  }

  // Collapsed summary (when results exist or a scan is running)
  if (collapsed && (hasResults || isScanning)) {
    const shownTargets = scanTargets ?? validTargets
    const shownModuleCount = scanModuleCount ?? selectedModules.length
    return (
      <div className="card px-5 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="min-w-0 space-y-0.5">
          <div className="flex items-baseline gap-3 flex-wrap">
            <span className="text-sm font-medium text-fg">{shownTargets.length} target dipindai</span>
            <span className="text-xs text-fg-3 tabular-nums">
              {shownModuleCount} dari {MODULE_NAMES.length} modul
            </span>
          </div>
          <p className="text-xs text-fg-2 font-mono truncate max-w-xl">
            {shownTargets.slice(0, 3).join(', ')}
            {shownTargets.length > 3 ? ` +${shownTargets.length - 3} lainnya` : ''}
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button type="button" onClick={() => setCollapsed(false)} className="btn-secondary">
            Ubah target / modul
            <ChevronDown size={16} className="text-fg-3" aria-hidden="true" />
          </button>

          {onResetScan && (
            <button
              type="button"
              onClick={onResetScan}
              className="btn-link h-8 px-2"
              title="Reset dan mulai pengujian baru"
            >
              <RotateCcw size={14} aria-hidden="true" />
              Scan baru
            </button>
          )}
        </div>
      </div>
    )
  }

  const importToneClass =
    importStatus?.tone === 'success' ? 'text-sev-secure' : importStatus?.tone === 'warning' ? 'text-sev-warning' : 'text-sev-insecure'

  return (
    <form onSubmit={handleSubmit} className="card">
      <div className="flex items-start justify-between gap-4 px-6 pt-5 pb-4 border-b border-white/[0.08]">
        <div className="space-y-1">
          <h2 className="text-base font-medium text-fg">Konfigurasi scan</h2>
          <p className="text-[13px] text-fg-2">Target dan modul yang akan diuji</p>
        </div>

        {(hasResults || isScanning) && (
          <button type="button" onClick={() => setCollapsed(true)} className="btn-link">
            Tutup panel
            <ChevronUp size={14} aria-hidden="true" />
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 p-6">
        {/* Targets */}
        <div className="lg:col-span-5 flex flex-col gap-3">
          <div className="flex items-center justify-between gap-3 h-6">
            <label htmlFor={formId} className="field-label">
              Target
            </label>
            <div className="flex items-center gap-4">
              <input
                ref={fileInputRef}
                id={fileInputId}
                type="file"
                accept={ACCEPTED_FILE_TYPES}
                onChange={handleImportFile}
                className="sr-only"
                tabIndex={-1}
                aria-hidden="true"
              />
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                disabled={isImporting}
                aria-describedby={importStatus ? importStatusId : undefined}
                className="btn-link"
                title="Impor target dari laporan scanner (Acunetix, Burp, Nessus, Nmap, ZAP, atau file teks)"
              >
                {isImporting ? <Loader2 size={14} className="animate-spin" aria-hidden="true" /> : <Upload size={14} aria-hidden="true" />}
                {isImporting ? 'Mengimpor' : 'Impor file'}
              </button>
              <button
                type="button"
                onClick={handleLoadSample}
                className="btn-link"
                title="Isi dengan contoh domain demo"
              >
                Contoh
              </button>
              {targetsInput && (
                <button
                  type="button"
                  onClick={handleClearTargets}
                  className="btn-link hover:text-sev-insecure"
                  title="Kosongkan daftar target"
                >
                  <Trash2 size={14} aria-hidden="true" />
                  Kosongkan
                </button>
              )}
            </div>
          </div>

          <textarea
            id={formId}
            value={targetsInput}
            onChange={(e) => setTargetsInput(e.target.value)}
            placeholder={`example.com\nhttps://api.domain.id\nsubdomain.target.org`}
            rows={8}
            className="input-field flex-1 font-mono text-xs leading-5 resize-y min-h-[160px]"
          />

          <div className="flex items-center justify-between text-xs">
            <span className="text-fg-3">Satu domain atau URL per baris</span>
            <span className={`font-mono tabular-nums ${validTargets.length > 0 ? 'text-fg' : 'text-fg-3'}`}>
              {validTargets.length} target
            </span>
          </div>

          <div id={importStatusId} role="status" aria-live="polite">
            {importStatus && (
              <p className="flex items-start gap-2 rounded-lg border border-white/[0.08] bg-ink-950 px-3 py-2 text-xs text-fg-2">
                {importStatus.tone === 'success' ? (
                  <CheckCircle2 size={14} className={`shrink-0 mt-px ${importToneClass}`} aria-hidden="true" />
                ) : (
                  <AlertTriangle size={14} className={`shrink-0 mt-px ${importToneClass}`} aria-hidden="true" />
                )}
                <span>{importStatus.message}</span>
              </p>
            )}
            {importStatus?.skipped && importStatus.skipped.length > 0 && <SkippedList entries={importStatus.skipped} />}
          </div>
        </div>

        {/* Presets and modules */}
        <div className="lg:col-span-7 space-y-6">
          <div className="space-y-3">
            <div className="flex items-center justify-between h-6">
              <span className="field-label">Preset</span>
              <span className="font-mono text-xs text-fg-3 tabular-nums">
                {selectedModules.length}/{MODULE_NAMES.length} modul
              </span>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2" role="radiogroup" aria-label="Preset">
              {SCAN_PRESETS.map((preset) => {
                const isSelected = activePreset === preset.id
                return (
                  <button
                    key={preset.id}
                    type="button"
                    role="radio"
                    aria-checked={isSelected}
                    onClick={() => handleApplyPreset(preset)}
                    className={`focus-ring rounded-lg border px-3 py-2 text-left transition-colors duration-150 ease-out ${
                      isSelected
                        ? 'bg-ink-800 border-accent/60 text-fg'
                        : 'bg-ink-950 border-white/[0.08] text-fg-2 hover:bg-ink-800 hover:text-fg'
                    }`}
                  >
                    <span className="block text-[13px] font-medium">{preset.name}</span>
                    <span className="block text-xs text-fg-3 mt-0.5">{preset.badge}</span>
                  </button>
                )
              })}
            </div>
          </div>

          <div className="space-y-3">
            <span className="field-label block">Modul</span>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {MODULE_CATEGORIES.map((cat) => {
                const categorySelectedCount = cat.modules.filter((m) => selectedModules.includes(m)).length
                const isAllSelected = categorySelectedCount === cat.modules.length
                const isNoneSelected = categorySelectedCount === 0
                const CategoryIcon = CATEGORY_ICON[cat.id] ?? Server

                return (
                  <div key={cat.id} className="rounded-lg border border-white/[0.08] bg-ink-950">
                    <div className="flex items-center justify-between px-3 h-9 border-b border-white/[0.06]">
                      <label className="flex items-center gap-2 cursor-pointer select-none">
                        <input
                          type="checkbox"
                          checked={isAllSelected}
                          ref={(el) => {
                            if (el) el.indeterminate = !isAllSelected && !isNoneSelected
                          }}
                          onChange={() => handleCategoryToggle(cat.modules)}
                          className="checkbox"
                        />
                        <CategoryIcon size={14} className="text-fg-3 shrink-0" aria-hidden="true" />
                        <span className="text-[13px] font-medium text-fg">{cat.title}</span>
                      </label>
                      <span className="font-mono text-xs text-fg-3 tabular-nums">
                        {categorySelectedCount}/{cat.modules.length}
                      </span>
                    </div>

                    <div className="px-3 py-2">
                      {cat.modules.map((moduleName) => (
                        <label
                          key={moduleName}
                          className="flex items-center gap-2 h-7 text-xs text-fg-2 hover:text-fg cursor-pointer select-none transition-colors duration-150 ease-out"
                        >
                          <input
                            type="checkbox"
                            checked={selectedModules.includes(moduleName)}
                            onChange={() => handleModuleToggle(moduleName)}
                            className="checkbox"
                          />
                          <span className="truncate">{moduleName}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                )
              })}
            </div>
          </div>
        </div>
      </div>

      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 px-6 py-4 border-t border-white/[0.08]">
        <p className="text-xs text-fg-3">Setiap modul dijalankan paralel terhadap semua target</p>

        <button
          type="submit"
          disabled={isLoading || isScanning || validTargets.length === 0 || selectedModules.length === 0}
          className="btn-primary h-10 px-5"
        >
          {isLoading || isScanning ? (
            <>
              <Loader2 size={16} className="animate-spin" aria-hidden="true" />
              <span>{isLoading ? 'Menyiapkan scan' : 'Scan berjalan'}</span>
            </>
          ) : (
            <span>
              Mulai uji keamanan
              <span className="ml-2 font-mono text-xs text-white/70 tabular-nums">
                {validTargets.length} target · {selectedModules.length} modul
              </span>
            </span>
          )}
        </button>
      </div>
    </form>
  )
}
