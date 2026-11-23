import { useMemo } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { FileArchive, RefreshCw, GitBranch } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { SeverityBadge } from '../components/ui/Badge'
import { Spinner, EmptyState } from '../components/ui/Misc'
import { useAuth } from '../lib/auth'
import { api } from '../lib/api'
import { formatTimestamp, severityRank } from '../lib/utils'

interface RepoRow {
  target: string
  displayName: string
  scanCount: number
  lastScanned: string
  worstSeverity: string
  lastScanId: string
}

export function RepositoriesPage() {
  const navigate = useNavigate()
  const { user } = useAuth()
  const { data: history, isLoading } = useQuery({ queryKey: ['history'], queryFn: api.getHistory })
  const canScan = user?.role === 'admin' || user?.role === 'analyst'

  const repos = useMemo<RepoRow[]>(() => {
    // Keyed by the repo/archive name, not the upload path: every GitHub
    // import or zip upload extracts to a fresh uploads/<uuid>/ folder, so
    // keying on the path listed the same repo once per scan.
    const byTarget = new Map<string, RepoRow>()
    // Older history entries sometimes lack codebase_filename; borrow it from
    // another scan of the same upload folder when one recorded it.
    const nameByTarget = new Map<string, string>()
    for (const entry of history ?? []) {
      if (entry.codebase_filename) nameByTarget.set(entry.target, entry.codebase_filename)
    }
    for (const entry of history ?? []) {
      if (!entry.target.includes('/uploads/')) continue
      const worst = entry.findings.reduce((acc, f) => (severityRank(f.severity) > severityRank(acc) ? f.severity : acc), 'Info')
      const name = entry.codebase_filename || nameByTarget.get(entry.target)
      const key = name || entry.target
      const existing = byTarget.get(key)
      const displayName = name || entry.target.split('/').filter(Boolean).slice(-2)[0] || entry.target
      if (!existing) {
        byTarget.set(key, {
          target: entry.target,
          displayName,
          scanCount: 1,
          lastScanned: entry.timestamp,
          worstSeverity: worst,
          lastScanId: entry.scan_id,
        })
      } else {
        existing.scanCount += 1
        if (new Date(entry.timestamp) > new Date(existing.lastScanned)) {
          existing.lastScanned = entry.timestamp
          existing.lastScanId = entry.scan_id
          existing.target = entry.target
          if (entry.codebase_filename) existing.displayName = entry.codebase_filename
        }
        if (severityRank(worst) > severityRank(existing.worstSeverity)) existing.worstSeverity = worst
      }
    }
    return [...byTarget.values()].sort((a, b) => new Date(b.lastScanned).getTime() - new Date(a.lastScanned).getTime())
  }, [history])

  return (
    <AppShell title="Repositories" subtitle="Codebases uploaded for Code Review — re-scan without re-uploading">
      <Card className="mb-10">
        <CardBody className="p-0">
          {isLoading ? (
            <div className="flex justify-center py-16">
              <Spinner className="size-6" />
            </div>
          ) : repos.length === 0 ? (
            <EmptyState
              icon={<GitBranch className="size-8" />}
              title="No repositories yet"
              description="Upload a codebase via Code Review to see it tracked here."
              action={
                canScan && (
                  <Button icon={<FileArchive className="size-4" />} onClick={() => navigate('/scan/new/code')}>
                    New Code Review
                  </Button>
                )
              }
            />
          ) : (
            <div className="divide-y divide-border">
              {repos.map((r) => (
                <div key={r.target} className="flex items-center gap-4 px-5 py-3.5">
                  <div className="flex size-8 shrink-0 items-center justify-center rounded-md bg-surface-alt text-text-muted">
                    <FileArchive className="size-3.5" />
                  </div>
                  <button
                    onClick={() => navigate(`/scan/${r.lastScanId}/report`)}
                    className="min-w-0 flex-1 text-left"
                  >
                    <p className="truncate text-sm font-medium text-text hover:underline">{r.displayName}</p>
                    <p className="text-xs text-text-muted">Last scanned {formatTimestamp(r.lastScanned)}</p>
                  </button>
                  <SeverityBadge severity={r.worstSeverity} size="sm" />
                  <p className="w-24 shrink-0 text-right text-xs text-text-secondary">{r.scanCount} scan(s)</p>
                  {canScan && (
                    <Button
                      variant="secondary"
                      size="sm"
                      icon={<RefreshCw className="size-3.5" />}
                      onClick={() => navigate('/scan/new/code', { state: rescanState(r) })}
                    >
                      Re-scan
                    </Button>
                  )}
                </div>
              ))}
            </div>
          )}
        </CardBody>
      </Card>
    </AppShell>
  )
}

// A GitHub import ("owner/repo@branch") is re-imported so the re-scan sees
// the repo's current code; a zip upload can only re-use its stored copy.
const GITHUB_IMPORT = /^([A-Za-z0-9-]+\/[A-Za-z0-9._-]+)@(.+)$/

function rescanState(r: RepoRow) {
  const m = GITHUB_IMPORT.exec(r.displayName)
  return m ? { githubRepo: m[1], githubBranch: m[2] } : { path: r.target, filename: r.displayName }
}
