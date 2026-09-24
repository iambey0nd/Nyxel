import { useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { useMutation } from '@tanstack/react-query'
import { Check, FileArchive, Layers, Sparkles, UploadCloud, X } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody, CardHeader } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Checkbox } from '../components/ui/Misc'
import { Spinner } from '../components/ui/Misc'
import { AuthorizationCard, type AuthMode } from '../components/scan/AuthorizationCard'
import { api, ApiError } from '../lib/api'
import { SAST_MODULE_GROUPS, type ScanStartRequest } from '../lib/types'

const ALL_MODULES = SAST_MODULE_GROUPS.flatMap((g) => g.modules)

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

interface RescanState {
  path?: string
  filename?: string
}

export function CodeReviewScanPage() {
  const navigate = useNavigate()
  const location = useLocation()
  const rescan = (location.state as RescanState | null) ?? null
  const fileInputRef = useRef<HTMLInputElement>(null)

  const [file, setFile] = useState<File | null>(null)
  const [uploadedPath, setUploadedPath] = useState<string | null>(rescan?.path ?? null)
  const [rescanFilename, setRescanFilename] = useState<string | null>(rescan?.filename ?? null)
  const [selectedModules, setSelectedModules] = useState<Set<string>>(new Set(ALL_MODULES))
  const [authMode, setAuthMode] = useState<AuthMode>('self')
  const [confirmAuthorized, setConfirmAuthorized] = useState('')
  const [authorizationPath, setAuthorizationPath] = useState('')
  const [dragOver, setDragOver] = useState(false)

  const upload = useMutation({
    mutationFn: (f: File) => api.uploadCodebase(f),
    onSuccess: (res) => setUploadedPath(res.path),
  })

  const startScan = useMutation({
    mutationFn: (req: ScanStartRequest) => api.startScan(req),
    onSuccess: (res) => navigate(`/scan/${res.scan_id}`),
  })

  const displayName = file?.name ?? rescanFilename ?? uploadedPath ?? null
  const authorizationGiven =
    (authMode === 'self' && confirmAuthorized.trim().length > 0) ||
    (authMode === 'file' && authorizationPath.trim().length > 0)
  const canSubmit = !!uploadedPath && authorizationGiven && !startScan.isPending && !upload.isPending

  function pickFile(f: File | null) {
    if (!f) return
    setFile(f)
    setRescanFilename(null)
    setUploadedPath(null)
    upload.mutate(f)
  }

  function clearFile() {
    setFile(null)
    setRescanFilename(null)
    setUploadedPath(null)
    upload.reset()
    if (fileInputRef.current) fileInputRef.current.value = ''
  }

  function toggleModule(name: string, checked: boolean) {
    setSelectedModules((prev) => {
      const next = new Set(prev)
      checked ? next.add(name) : next.delete(name)
      return next
    })
  }

  function handleSubmit() {
    if (!canSubmit || !uploadedPath) return
    startScan.mutate({
      target: uploadedPath,
      scan_mode: 'SAST',
      modules: Array.from(selectedModules),
      confirm_authorized: authMode === 'self' ? confirmAuthorized.trim() : undefined,
      authorization_path: authMode === 'file' ? authorizationPath.trim() : undefined,
      codebase_filename: displayName ?? undefined,
    })
  }

  return (
    <AppShell title="New Code Review" subtitle="Upload a codebase for static analysis">
      <div className="space-y-5 pb-10">
        <Card>
          <CardHeader
            title="Codebase"
            subtitle={rescan?.path ? 'Re-scanning a previously uploaded codebase' : 'A .zip of the project to scan, up to 150MB'}
            action={<FileArchive className="size-4 text-text-muted" />}
          />
          <CardBody>
            {!file && !displayName ? (
              <label
                onDragOver={(e) => {
                  e.preventDefault()
                  setDragOver(true)
                }}
                onDragLeave={() => setDragOver(false)}
                onDrop={(e) => {
                  e.preventDefault()
                  setDragOver(false)
                  pickFile(e.dataTransfer.files[0] ?? null)
                }}
                className={`flex cursor-pointer flex-col items-center justify-center rounded-lg border-2 border-dashed px-6 py-10 text-center transition-colors ${
                  dragOver ? 'border-accent bg-accent-soft' : 'border-border hover:border-border-strong'
                }`}
              >
                <UploadCloud className="size-7 text-text-muted" strokeWidth={1.5} />
                <p className="mt-3 text-sm font-medium text-text">Drop a .zip here, or click to browse</p>
                <p className="mt-1 text-xs text-text-muted">Source only — exclude node_modules, venvs, and build artifacts</p>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".zip"
                  className="hidden"
                  onChange={(e) => pickFile(e.target.files?.[0] ?? null)}
                />
              </label>
            ) : (
              <div className="flex items-center gap-3 rounded-lg border border-border px-4 py-3">
                <FileArchive className="size-5 shrink-0 text-text-muted" />
                <div className="min-w-0 flex-1">
                  <p className="truncate text-sm font-medium text-text">{displayName}</p>
                  <p className="text-xs text-text-muted">
                    {file ? formatBytes(file.size) : 'Already uploaded — no need to re-upload'}
                  </p>
                </div>
                {upload.isPending && <Spinner className="size-4 shrink-0" />}
                {uploadedPath && <Check className="size-4 shrink-0 text-success" />}
                <button onClick={clearFile} className="shrink-0 rounded p-1 text-text-muted hover:bg-surface-alt hover:text-critical">
                  <X className="size-4" />
                </button>
              </div>
            )}
            {upload.isError && (
              <p className="mt-2 text-xs text-critical">
                {upload.error instanceof ApiError ? upload.error.message : 'Upload failed.'}
              </p>
            )}
          </CardBody>
        </Card>

        <AuthorizationCard
          authMode={authMode}
          setAuthMode={setAuthMode}
          confirmAuthorized={confirmAuthorized}
          setConfirmAuthorized={setConfirmAuthorized}
          authorizationPath={authorizationPath}
          setAuthorizationPath={setAuthorizationPath}
          authorizationGiven={authorizationGiven}
        />

        <Card>
          <CardHeader
            title="Modules"
            subtitle={`${selectedModules.size} of ${ALL_MODULES.length} selected`}
            action={
              <div className="flex gap-1.5">
                <button className="text-xs font-medium text-accent hover:underline" onClick={() => setSelectedModules(new Set(ALL_MODULES))}>
                  All
                </button>
                <span className="text-xs text-text-muted">/</span>
                <button className="text-xs font-medium text-accent hover:underline" onClick={() => setSelectedModules(new Set())}>
                  None
                </button>
              </div>
            }
          />
          <CardBody className="space-y-4">
            {SAST_MODULE_GROUPS.map((group) => (
              <div key={group.label}>
                <p className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-text-muted">
                  <Layers className="size-3.5" />
                  {group.label}
                </p>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {group.modules.map((m) => (
                    <Checkbox key={m} label={m} checked={selectedModules.has(m)} onChange={(v) => toggleModule(m, v)} />
                  ))}
                </div>
              </div>
            ))}
          </CardBody>
        </Card>

        {startScan.isError && (
          <div className="rounded-lg border border-critical/30 bg-critical-soft px-4 py-3 text-sm text-critical">
            {startScan.error instanceof ApiError ? startScan.error.message : 'Failed to start scan.'}
          </div>
        )}

        <div className="flex items-center justify-between rounded-xl border border-border bg-surface px-5 py-4">
          <p className="text-xs text-text-muted">
            {!displayName
              ? 'Upload a codebase to continue.'
              : upload.isPending
                ? 'Uploading and extracting archive…'
                : !authorizationGiven
                  ? 'Authorization is required before a scan can launch.'
                  : `Ready to scan ${displayName} with ${selectedModules.size} module(s).`}
          </p>
          <Button size="lg" icon={<Sparkles className="size-4" />} disabled={!canSubmit} loading={startScan.isPending} onClick={handleSubmit}>
            Launch Scan
          </Button>
        </div>
      </div>
    </AppShell>
  )
}
