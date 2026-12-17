import { useEffect, useState, useId, useRef } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cookie,
  Globe,
  Loader2,
  Lock,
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
import { plural } from '../utils/plural'
import { rovingKeyDown } from '../utils/roving'
import { checkTargets } from '../utils/targets'

interface ImportStatus {
  tone: 'success' | 'warning' | 'error'
  message: string
  skipped?: SkippedEntry[]
}

const SKIP_LABELS: Record<SkipReason, string> = {
  duplicate: 'Duplicate',
  status: 'Inactive status',
  group: 'Group / apex row',
  reference: 'Reference site',
  invalid: 'Not a valid host',
}

/** Max entries listed per skip reason; the rest are summarized as "+N more". */
const MAX_SKIPPED_SHOWN = 20

/** Build the status line shown under the textarea after a file import. */
function describeImport(fileName: string, result: ImportResult): ImportStatus {
  if (result.hosts.length === 0) {
    return { tone: 'error', message: `No targets found in ${fileName}.`, skipped: result.skipped }
  }

  let message = `${plural(result.hosts.length, 'target')} imported from ${result.format.label}.`
  const warnings: string[] = []
  if (result.isGeneric) warnings.push('Targets were detected automatically; check the list before scanning.')
  if (result.exceedsLimit) warnings.push(`Exceeds the limit of ${MAX_TARGETS_PER_SCAN} targets per scan.`)
  else if (result.hosts.length > TARGET_BATCH_SIZE) {
    const batches = Math.ceil(result.hosts.length / TARGET_BATCH_SIZE)
    warnings.push(`Will run in ${batches} ${batches === 1 ? 'batch' : 'batches'} (${TARGET_BATCH_SIZE} targets per batch).`)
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
      <summary className="cursor-pointer rounded hover:text-fg focus-ring">Show {entries.length} skipped {entries.length === 1 ? 'entry' : 'entries'}</summary>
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
              {items.length > MAX_SKIPPED_SHOWN && ` +${items.length - MAX_SKIPPED_SHOWN} more`}
            </dd>
          </div>
        ))}
      </dl>
    </details>
  )
}

function describeImportError(error: unknown): string {
  if (error instanceof TargetImportError) {
    if (error.code === 'too-large') return 'File too large (max 50 MB).'
    if (error.code === 'binary') return 'Binary files (e.g. PDF) are not supported. Export as HTML, XML, JSON, CSV, TXT or DOCX.'
  }
  return 'Could not read the file.'
}

interface ScanFormProps {
  onSubmit: (targets: string[], modules: string[]) => void
  isLoading: boolean
  isScanning?: boolean
  hasResults?: boolean
  // What the server accepted for the current scan (after dedupe and validation)
  scanTargets?: string[]
  scanModuleCount?: number
}

export function ScanForm({
  onSubmit,
  isLoading,
  isScanning = false,
  hasResults = false,
  scanTargets,
  scanModuleCount,
}: ScanFormProps) {
  const [targetsInput, setTargetsInput] = useState('')
  // Default to Full Audit (all modules selected)
  const [selectedModules, setSelectedModules] = useState<string[]>([...MODULE_NAMES])
  const [collapsed, setCollapsed] = useState(false)
  const [activePreset, setActivePreset] = useState<string>('full')

  const [importStatus, setImportStatus] = useState<ImportStatus | null>(null)
  const [isImporting, setIsImporting] = useState(false)
  // Shown next to the field it is about, after a submit attempt
  const [formError, setFormError] = useState<{ field: 'targets' | 'modules'; message: string } | null>(null)
  const fileInputRef = useRef<HTMLInputElement>(null)
  const textareaRef = useRef<HTMLTextAreaElement>(null)
  const firstModuleRef = useRef<HTMLInputElement>(null)
  const expandButtonRef = useRef<HTMLButtonElement>(null)
  const collapseButtonRef = useRef<HTMLButtonElement>(null)

  const formId = useId()
  const fileInputId = `${formId}-file`
  const importStatusId = `${formId}-import-status`
  const targetsHintId = `${formId}-targets-hint`
  const targetsErrorId = `${formId}-targets-error`
  const modulesErrorId = `${formId}-modules-error`

  const { targets: validTargets, rejected } = checkTargets(targetsInput)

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
    if (formError?.field === 'modules') setFormError(null)
  }

  const handleModuleToggle = (module: string) => {
    setSelectedModules(prev => {
      const next = prev.includes(module) ? prev.filter(m => m !== module) : [...prev, module]
      setActivePreset(detectActivePreset(next))
      return next
    })
    if (formError?.field === 'modules') setFormError(null)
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
    if (formError?.field === 'modules') setFormError(null)
  }

  const handleLoadSample = () => {
    // Reserved names only (RFC 2606): the demo must never probe a real third party
    setTargetsInput('example.com\nexample.org')
    setImportStatus(null)
    setFormError(null)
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
      setFormError({
        field: 'targets',
        message: rejected.length ? 'None of the lines can be scanned; fix the lines listed below' : 'Add at least one domain or URL',
      })
      textareaRef.current?.focus()
      return
    }

    if (!selectedModules.length) {
      setFormError({ field: 'modules', message: 'Pick at least one module' })
      firstModuleRef.current?.focus()
      return
    }

    setFormError(null)

    // Auto collapse form when scan starts
    setCollapsed(true)
    onSubmit(validTargets, selectedModules)
  }

  const CATEGORY_ICON: Record<string, typeof Lock> = {
    'ssl-tls': Lock,
    'web-headers': Globe,
    cookies: Cookie,
  }

  const showSummary = collapsed && (hasResults || isScanning)

  // Collapsing or expanding unmounts the focused control; hand focus to the toggle that replaced it
  const didMount = useRef(false)
  useEffect(() => {
    if (!didMount.current) {
      didMount.current = true
      return
    }
    const toggle = showSummary ? expandButtonRef : collapseButtonRef
    toggle.current?.focus()
  }, [showSummary])

  // Collapsed summary (when results exist or a scan is running)
  if (showSummary) {
    const shownTargets = scanTargets ?? validTargets
    const shownModuleCount = scanModuleCount ?? selectedModules.length
    return (
      <div className="card px-5 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="min-w-0 space-y-0.5">
          <div className="flex items-baseline gap-3 flex-wrap">
            <span className="text-sm font-medium text-fg">{plural(shownTargets.length, 'target')} scanned</span>
            <span className="text-xs text-fg-3 tabular-nums">
              {shownModuleCount} of {plural(MODULE_NAMES.length, 'module')}
            </span>
          </div>
          <p className="text-xs text-fg-2 font-mono truncate max-w-xl">
            {shownTargets.slice(0, 3).join(', ')}
            {shownTargets.length > 3 ? ` +${shownTargets.length - 3} more` : ''}
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button ref={expandButtonRef} type="button" onClick={() => setCollapsed(false)} className="btn-secondary">
            Edit targets / modules
            <ChevronDown size={16} className="text-fg-3" aria-hidden="true" />
          </button>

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
          <h2 className="text-base font-medium text-fg">Scan setup</h2>
        </div>

        {(hasResults || isScanning) && (
          <button ref={collapseButtonRef} type="button" onClick={() => setCollapsed(true)} className="btn-link">
            Hide panel
            <ChevronUp size={14} aria-hidden="true" />
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 p-6">
        {/* Targets */}
        <div className="lg:col-span-5 flex flex-col gap-3">
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 min-h-8">
            <label htmlFor={formId} className="field-label">
              Target
            </label>
            <div className="flex flex-wrap items-center gap-1">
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
                title="Import targets from a scanner report (Acunetix, Burp, Nessus, Nmap, ZAP, or a text file)"
              >
                {isImporting ? <Loader2 size={14} className="animate-spin" aria-hidden="true" /> : <Upload size={14} aria-hidden="true" />}
                {isImporting ? 'Importing' : 'Import file'}
              </button>
              <button
                type="button"
                onClick={handleLoadSample}
                className="btn-link"
                title="Fill in demo domains"
              >
                Example
              </button>
              {targetsInput && (
                <button
                  type="button"
                  onClick={handleClearTargets}
                  className="btn-link hover:text-sev-insecure"
                  title="Clear the target list"
                >
                  <Trash2 size={14} aria-hidden="true" />
                  Clear
                </button>
              )}
            </div>
          </div>

          <textarea
            ref={textareaRef}
            id={formId}
            value={targetsInput}
            onChange={(e) => {
              setTargetsInput(e.target.value)
              if (formError?.field === 'targets') setFormError(null)
            }}
            placeholder={`example.com\nhttps://api.domain.id\nsubdomain.target.org`}
            rows={8}
            aria-invalid={formError?.field === 'targets' || undefined}
            aria-describedby={[targetsHintId, formError?.field === 'targets' ? targetsErrorId : null].filter(Boolean).join(' ')}
            className="input-field flex-1 font-mono text-base sm:text-xs leading-5 resize-y min-h-[160px]"
          />

          {formError?.field === 'targets' && (
            <p id={targetsErrorId} role="alert" className="flex items-center gap-2 text-xs text-sev-insecure">
              <AlertTriangle size={14} className="shrink-0" aria-hidden="true" />
              {formError.message}
            </p>
          )}

          <div id={targetsHintId} className="flex items-center justify-between text-xs">
            <span className="text-fg-3">One domain or URL per line</span>
            <span className={`font-mono tabular-nums ${validTargets.length > 0 ? 'text-fg' : 'text-fg-3'}`}>
              {plural(validTargets.length, 'target')}
            </span>
          </div>

          {rejected.length > 0 && (
            <div className="rounded-lg border border-sev-warning/30 bg-ink-950 px-3 py-2 text-xs">
              <p className="flex items-center gap-2 font-medium text-fg">
                <AlertTriangle size={14} className="shrink-0 text-sev-warning" aria-hidden="true" />
                {rejected.length === 1 ? '1 line won\'t be scanned' : `${rejected.length} lines won't be scanned`}
              </p>
              <ul className="mt-1.5 space-y-1 pl-6">
                {rejected.slice(0, MAX_SKIPPED_SHOWN).map((entry, index) => (
                  <li key={`${entry.line}-${index}`} className="text-fg-2">
                    <span className="font-mono text-fg break-all">{entry.line}</span> {entry.reason}
                  </li>
                ))}
                {rejected.length > MAX_SKIPPED_SHOWN && (
                  <li className="text-fg-3">+{rejected.length - MAX_SKIPPED_SHOWN} more</li>
                )}
              </ul>
            </div>
          )}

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
                {selectedModules.length}/{plural(MODULE_NAMES.length, 'module')}
              </span>
            </div>

            <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-5 gap-2" role="radiogroup" aria-label="Preset">
              {SCAN_PRESETS.map((preset, index) => {
                const isSelected = activePreset === preset.id
                const selectedIndex = SCAN_PRESETS.findIndex((item) => item.id === activePreset)
                // One Tab stop: the selected preset, or the first one when the modules form a custom set
                const isTabStop = selectedIndex === -1 ? index === 0 : isSelected
                return (
                  <button
                    key={preset.id}
                    type="button"
                    role="radio"
                    aria-checked={isSelected}
                    tabIndex={isTabStop ? 0 : -1}
                    onClick={() => handleApplyPreset(preset)}
                    onKeyDown={(event) => rovingKeyDown(event, SCAN_PRESETS, index, handleApplyPreset)}
                    className={`focus-ring rounded-lg border px-3 py-2 text-left transition-colors duration-150 ease-out ${
                      isSelected
                        ? 'bg-ink-800 border-accent/60 text-fg'
                        : 'bg-ink-950 border-white/[0.08] text-fg-2 hover:bg-ink-800 hover:text-fg'
                    }`}
                  >
                    <span className="block text-[13px] font-medium">{preset.name}</span>
                    <span className="block text-xs text-fg-2 mt-0.5">{preset.badge}</span>
                  </button>
                )
              })}
            </div>
          </div>

          <div className="space-y-3">
            <span className="field-label block">Modules</span>
            {formError?.field === 'modules' && (
              <p id={modulesErrorId} role="alert" className="flex items-center gap-2 text-xs text-sev-insecure">
                <AlertTriangle size={14} className="shrink-0" aria-hidden="true" />
                {formError.message}
              </p>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {MODULE_CATEGORIES.map((cat, categoryIndex) => {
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
                      {cat.modules.map((moduleName, moduleIndex) => (
                        <label
                          key={moduleName}
                          className="flex items-center gap-2 min-h-8 py-1 text-xs leading-4 text-fg-2 hover:text-fg cursor-pointer select-none transition-colors duration-150 ease-out"
                        >
                          <input
                            ref={categoryIndex === 0 && moduleIndex === 0 ? firstModuleRef : undefined}
                            type="checkbox"
                            checked={selectedModules.includes(moduleName)}
                            onChange={() => handleModuleToggle(moduleName)}
                            aria-describedby={formError?.field === 'modules' ? modulesErrorId : undefined}
                            className="checkbox"
                          />
                          <span>{moduleName}</span>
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

      <div className="flex justify-end px-6 py-4 border-t border-white/[0.08]">
        <button
          type="submit"
          disabled={isLoading || isScanning}
          className="btn-primary h-10 px-5"
        >
          {isLoading || isScanning ? (
            <>
              <Loader2 size={16} className="animate-spin" aria-hidden="true" />
              <span>{isLoading ? 'Preparing scan' : 'Scan running'}</span>
            </>
          ) : (
            <span>
              Start security scan
              <span className="ml-2 font-mono text-xs font-normal text-white tabular-nums">
                {plural(validTargets.length, 'target')} · {plural(selectedModules.length, 'module')}
              </span>
            </span>
          )}
        </button>
      </div>
    </form>
  )
}
