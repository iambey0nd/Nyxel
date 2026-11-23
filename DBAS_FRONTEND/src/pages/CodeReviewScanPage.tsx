import { useEffect, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Check, ChevronDown, ExternalLink, FileArchive, Github, Layers, ShieldCheck, Sparkles, UploadCloud, X } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody, CardHeader } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Select } from '../components/ui/Input'
import { Spinner } from '../components/ui/Misc'
import { AuthorizationCard, type AuthMode } from '../components/scan/AuthorizationCard'
import { AIValidationToggle, resolvePreferredProvider } from '../components/scan/AIValidationToggle'
import { cn } from '../lib/utils'
import { api, ApiError } from '../lib/api'
import { SAST_MODULE_GROUPS, type ScanStartRequest } from '../lib/types'

type SourceMode = 'upload' | 'github'

// Every module runs on every code review -- no per-module opt out. This
// list is sent as-is on submit; the modules section is a read-only
// catalogue that explains what each does.
const ALL_MODULES = SAST_MODULE_GROUPS.flatMap((g) => g.modules.map((m) => m.name))

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

interface RescanState {
  path?: string
  filename?: string
  githubRepo?: string
  githubBranch?: string
}

export function CodeReviewScanPage() {
  const navigate = useNavigate()
  const location = useLocation()
  const rescan = (location.state as RescanState | null) ?? null
  const fileInputRef = useRef<HTMLInputElement>(null)

  const [sourceMode, setSourceMode] = useState<SourceMode>(rescan?.githubRepo ? 'github' : 'upload')
  const [file, setFile] = useState<File | null>(null)
  const [uploadedPath, setUploadedPath] = useState<string | null>(rescan?.path ?? null)
  const [rescanFilename, setRescanFilename] = useState<string | null>(rescan?.filename ?? null)
  const [selectedRepo, setSelectedRepo] = useState('')
  const [selectedBranch, setSelectedBranch] = useState('')
  const [expandedModule, setExpandedModule] = useState<string | null>(null)
  const [authMode, setAuthMode] = useState<AuthMode>('self')
  const [confirmAuthorized, setConfirmAuthorized] = useState('')
  const [authorizationPath, setAuthorizationPath] = useState('')
  const [dragOver, setDragOver] = useState(false)
  const [llmValidate, setLlmValidate] = useState(false)
  const { data: llmStatus } = useQuery({ queryKey: ['llm-status'], queryFn: api.getLlmStatus })

  const upload = useMutation({
    mutationFn: (f: File) => api.uploadCodebase(f),
    onSuccess: (res) => setUploadedPath(res.path),
  })

  const { data: githubStatus } = useQuery({
    queryKey: ['github-status'],
    queryFn: api.getGithubStatus,
    enabled: sourceMode === 'github',
  })
  const { data: githubRepos, isLoading: reposLoading } = useQuery({
    queryKey: ['github-repos'],
    queryFn: api.listGithubRepos,
    enabled: sourceMode === 'github' && !!githubStatus?.connected,
  })

  const importRepo = useMutation({
    mutationFn: (args?: { repo: string; branch: string }) =>
      api.importGithubRepo(args?.repo ?? selectedRepo, args?.branch ?? selectedBranch),
    onSuccess: (res) => {
      setUploadedPath(res.path)
      setRescanFilename(res.filename)
    },
  })

  // Re-scan of a GitHub import: fetch the repo's current code rather than
  // the snapshot taken at the original import.
  const githubRescan = rescan?.githubRepo ? { repo: rescan.githubRepo, branch: rescan.githubBranch ?? '' } : null
  const startedRescanImport = useRef(false)
  useEffect(() => {
    if (githubRescan && !startedRescanImport.current) {
      startedRescanImport.current = true
      importRepo.mutate(githubRescan)
    }
  }, [githubRescan, importRepo])

  const startScan = useMutation({
    mutationFn: (req: ScanStartRequest) => api.startScan(req),
    onSuccess: (res) => navigate(`/scan/${res.scan_id}`),
  })

  const displayName = file?.name ?? rescanFilename ?? uploadedPath ?? null
  const authorizationGiven =
    (authMode === 'self' && confirmAuthorized.trim().length > 0) ||
    (authMode === 'file' && authorizationPath.trim().length > 0)
  const canSubmit = !!uploadedPath && authorizationGiven && !startScan.isPending && !upload.isPending && !importRepo.isPending

  function switchSourceMode(mode: SourceMode) {
    setSourceMode(mode)
    setFile(null)
    setRescanFilename(null)
    setUploadedPath(null)
    setSelectedRepo('')
    setSelectedBranch('')
    upload.reset()
    importRepo.reset()
    if (fileInputRef.current) fileInputRef.current.value = ''
  }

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
    setSelectedRepo('')
    setSelectedBranch('')
    upload.reset()
    importRepo.reset()
    if (fileInputRef.current) fileInputRef.current.value = ''
  }

  function handleSubmit() {
    if (!canSubmit || !uploadedPath) return
    startScan.mutate({
      target: uploadedPath,
      scan_mode: 'SAST',
      modules: ALL_MODULES,
      confirm_authorized: authMode === 'self' ? confirmAuthorized.trim() : undefined,
      authorization_path: authMode === 'file' ? authorizationPath.trim() : undefined,
      codebase_filename: displayName ?? undefined,
      llm_validate: llmValidate,
      llm_provider: resolvePreferredProvider(llmStatus),
    })
  }

  return (
    <AppShell title="New Code Review" subtitle="Upload a codebase for static analysis">
      <div className="space-y-5 pb-10">
        <Card>
          <CardHeader
            title="Codebase"
            subtitle={
              githubRescan
                ? `Re-importing ${githubRescan.repo}@${githubRescan.branch} from GitHub for a fresh scan`
                : rescan?.path
                  ? 'Re-scanning a previously uploaded codebase'
                  : 'Upload a .zip (up to 150MB) or import a repo from GitHub'
            }
            action={<FileArchive className="size-4 text-text-muted" />}
          />
          <CardBody>
            {!file && !displayName && !rescan?.path && !githubRescan && (
              <div className="mb-3 flex gap-2">
                <button
                  className={cn(
                    'flex-1 rounded-lg border px-3 py-2 text-left text-sm transition-colors',
                    sourceMode === 'upload' ? 'border-accent bg-accent-soft' : 'border-border hover:bg-surface-alt'
                  )}
                  onClick={() => switchSourceMode('upload')}
                >
                  <span className="flex items-center gap-1.5 font-medium text-text">
                    <UploadCloud className="size-3.5" /> Upload .zip
                  </span>
                </button>
                <button
                  className={cn(
                    'flex-1 rounded-lg border px-3 py-2 text-left text-sm transition-colors',
                    sourceMode === 'github' ? 'border-accent bg-accent-soft' : 'border-border hover:bg-surface-alt'
                  )}
                  onClick={() => switchSourceMode('github')}
                >
                  <span className="flex items-center gap-1.5 font-medium text-text">
                    <Github className="size-3.5" /> GitHub Repository
                  </span>
                </button>
              </div>
            )}

            {!file && !displayName && sourceMode === 'github' ? (
              githubStatus === undefined ? (
                <div className="flex justify-center py-6">
                  <Spinner className="size-5" />
                </div>
              ) : !githubStatus.configured ? (
                <p className="rounded-lg border border-border px-3 py-2.5 text-xs text-text-muted">
                  GitHub integration isn't configured on this server yet.
                </p>
              ) : !githubStatus.connected ? (
                <div className="flex items-center justify-between rounded-lg border border-border px-3 py-2.5">
                  <p className="text-xs text-text-muted">Connect a GitHub account to import a repo directly.</p>
                  <Button size="sm" variant="secondary" icon={<ExternalLink className="size-3.5" />} onClick={() => navigate('/settings')}>
                    Connect in Settings
                  </Button>
                </div>
              ) : (
                <div className="space-y-3">
                  {reposLoading ? (
                    <div className="flex justify-center py-6">
                      <Spinner className="size-5" />
                    </div>
                  ) : (
                    <Select
                      label="Repository"
                      options={[
                        { label: 'Select a repository…', value: '' },
                        ...(githubRepos ?? []).map((r) => ({
                          label: `${r.full_name}${r.private ? ' (private)' : ''}`,
                          value: r.full_name,
                        })),
                      ]}
                      value={selectedRepo}
                      onChange={(e) => {
                        const fullName = e.target.value
                        setSelectedRepo(fullName)
                        const repo = (githubRepos ?? []).find((r) => r.full_name === fullName)
                        setSelectedBranch(repo?.default_branch ?? '')
                      }}
                    />
                  )}
                  {selectedRepo && (
                    <Button
                      size="sm"
                      icon={<Github className="size-3.5" />}
                      loading={importRepo.isPending}
                      onClick={() => importRepo.mutate()}
                    >
                      Import {selectedRepo}
                      {selectedBranch ? `@${selectedBranch}` : ''}
                    </Button>
                  )}
                  {importRepo.isError && (
                    <p className="text-xs text-critical">
                      {importRepo.error instanceof ApiError ? importRepo.error.message : 'Failed to import repository.'}
                    </p>
                  )}
                </div>
              )
            ) : !file && !displayName ? (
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
                    {file ? formatBytes(file.size) : 'Ready to scan'}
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
            subtitle={`All ${ALL_MODULES.length} modules run on every code review — click any to see what it does`}
            action={<ShieldCheck className="size-4 text-accent" />}
          />
          <CardBody className="space-y-4">
            <div className="flex items-start gap-2 rounded-lg border border-accent/20 bg-accent-soft px-3 py-2.5 text-xs text-text-muted">
              <Sparkles className="mt-0.5 size-3.5 shrink-0 text-accent-text" />
              <span>
                A complete code review checks both the code you wrote and the dependencies you pulled in, so
                Nyxel runs the full static-analysis battery on every upload.
              </span>
            </div>
            {SAST_MODULE_GROUPS.map((group) => (
              <div key={group.label}>
                <p className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-text-muted">
                  <Layers className="size-3.5" />
                  {group.label}
                </p>
                <div className="space-y-1.5">
                  {group.modules.map((m) => {
                    const isOpen = expandedModule === m.name
                    return (
                      <div key={m.name} className="overflow-hidden rounded-lg border border-border bg-bg">
                        <button
                          className="flex w-full items-center justify-between gap-2 px-3 py-2.5 text-left transition-colors hover:bg-surface-alt"
                          onClick={() => setExpandedModule(isOpen ? null : m.name)}
                          aria-expanded={isOpen}
                        >
                          <span className="text-sm font-medium text-text">{m.name}</span>
                          <ChevronDown
                            className={cn('size-4 shrink-0 text-text-muted transition-transform', isOpen && 'rotate-180')}
                          />
                        </button>
                        {isOpen && (
                          <p className="border-t border-border px-3 py-2.5 text-xs leading-relaxed text-text-muted">
                            {m.description}
                          </p>
                        )}
                      </div>
                    )
                  })}
                </div>
              </div>
            ))}
          </CardBody>
        </Card>

        <AIValidationToggle enabled={llmValidate} setEnabled={setLlmValidate} />

        {startScan.isError && (
          <div className="rounded-lg border border-critical/30 bg-critical-soft px-4 py-3 text-sm text-critical">
            {startScan.error instanceof ApiError ? startScan.error.message : 'Failed to start scan.'}
          </div>
        )}

        <div className="flex items-center justify-between rounded-xl border border-border bg-surface px-5 py-4">
          <p className="text-xs text-text-muted">
            {!displayName
              ? 'Upload a codebase or import a GitHub repo to continue.'
              : upload.isPending
                ? 'Uploading and extracting archive…'
                : importRepo.isPending
                  ? 'Importing repository…'
                  : !authorizationGiven
                  ? 'Authorization is required before a scan can launch.'
                  : `Ready to scan ${displayName} across all ${ALL_MODULES.length} modules.`}
          </p>
          <Button size="lg" icon={<Sparkles className="size-4" />} disabled={!canSubmit} loading={startScan.isPending} onClick={handleSubmit}>
            Launch Scan
          </Button>
        </div>
      </div>
    </AppShell>
  )
}
