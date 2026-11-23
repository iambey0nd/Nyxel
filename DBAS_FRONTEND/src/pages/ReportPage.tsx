import { Link, useParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { ChevronRight, Download, ScrollText, ShieldCheck } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody, CardHeader } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { SeverityBadge, Badge } from '../components/ui/Badge'
import { Spinner, EmptyState } from '../components/ui/Misc'
import { api } from '../lib/api'
import { cn, formatDuration, formatTimestamp, severityRank } from '../lib/utils'
import type { ReportFinding } from '../lib/types'

const RISK_TONE: Record<string, string> = {
  CRITICAL: 'text-critical bg-critical-soft',
  HIGH: 'text-high bg-high-soft',
  MEDIUM: 'text-medium bg-medium-soft',
  LOW: 'text-low bg-low-soft',
  INFO: 'text-info bg-info-soft',
}

export function ReportPage() {
  const { scanId } = useParams<{ scanId: string }>()
  const { data: entry, isLoading } = useQuery({
    queryKey: ['history-item', scanId],
    queryFn: () => api.getHistoryItem(scanId!),
    enabled: !!scanId,
  })

  if (isLoading) {
    return (
      <AppShell title="Report">
        <div className="flex justify-center py-24">
          <Spinner className="size-6" />
        </div>
      </AppShell>
    )
  }

  if (!entry) {
    return (
      <AppShell title="Report">
        <EmptyState title="Report not found" description="This scan may still be finalizing its report." />
      </AppShell>
    )
  }

  const s = entry.summary
  const sortedFindings = [...entry.findings].sort((a, b) => severityRank(b.severity) - severityRank(a.severity))
  // A Code Review (SAST) scan's real `target` is a server-side extraction
  // path (uploads/<uuid>/codebase) -- meaningless to a human. Prefer the
  // friendly repo/zip name RepositoriesPage.tsx already uses the same way.
  const displayTarget = entry.codebase_filename || entry.target

  return (
    <AppShell
      title={displayTarget}
      subtitle={`${formatTimestamp(entry.timestamp)} · ${formatDuration(entry.scan_duration_seconds)}`}
      actions={
        <div className="flex flex-wrap justify-end gap-2">
          {entry.report_pdf && (
            <Button size="sm" variant="secondary" icon={<Download className="size-3.5" />} onClick={() => window.open(api.reportPdfUrl(entry.report_pdf), '_blank')}>
              Audit PDF
            </Button>
          )}
          {entry.poc_pdf && (
            <Button size="sm" variant="secondary" icon={<Download className="size-3.5" />} onClick={() => window.open(api.pocPdfUrl(entry.poc_pdf), '_blank')}>
              PoC PDF
            </Button>
          )}
          {entry.remediation_pdf && (
            <Button size="sm" variant="secondary" icon={<Download className="size-3.5" />} onClick={() => window.open(api.remediationPdfUrl(entry.remediation_pdf), '_blank')}>
              Remediation PDF
            </Button>
          )}
        </div>
      }
    >
      <div className="space-y-5 pb-10">
        {/* Executive summary */}
        <Card>
          <CardBody className="flex flex-wrap items-center gap-8 py-6">
            <div className={cn('rounded-xl px-4 py-3 text-center', RISK_TONE[s.risk_rating] ?? RISK_TONE.INFO)}>
              <p className="text-[11px] font-semibold uppercase tracking-wide opacity-80">Risk Rating</p>
              <p className="text-xl font-extrabold">{s.risk_rating}</p>
            </div>
            {(['critical', 'high', 'medium', 'low', 'info'] as const).map((key) => (
              <div key={key} className="text-center">
                <SeverityBadge severity={key[0].toUpperCase() + key.slice(1)} size="sm" />
                <p className="mt-1.5 text-2xl font-bold text-text">{s[key]}</p>
              </div>
            ))}
            <p className="ml-auto max-w-sm text-sm text-text-secondary">
              {s.summary_text}
              {!!s.suppressed_findings && (
                <span className="mt-1 block text-xs text-text-muted">
                  {s.suppressed_findings} finding(s) hidden (marked false-positive/accepted-risk on a prior scan)
                </span>
              )}
            </p>
          </CardBody>
        </Card>

        {/* Compliance coverage */}
        {Object.keys(s.compliance_coverage || {}).length > 0 && (
          <Card>
            <CardHeader
              title="Compliance Coverage"
              subtitle="Controls this scan's findings map to — audit-supporting evidence, not a certification"
              action={<ShieldCheck className="size-4 text-text-muted" />}
            />
            <CardBody>
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                {Object.entries(s.compliance_coverage).map(([key, fw]) => (
                  <div key={key} className="rounded-lg border border-border p-3">
                    <p className="mb-2 text-xs font-semibold text-text">{fw.label}</p>
                    <div className="space-y-1.5">
                      {Object.entries(fw.controls).map(([controlId, c]) => (
                        <div key={controlId} className="flex items-center justify-between gap-2 text-xs">
                          <span className="truncate text-text-secondary" title={controlId}>
                            {controlId}
                          </span>
                          <span className="flex shrink-0 items-center gap-1.5">
                            <SeverityBadge severity={c.max_severity} size="sm" />
                            <span className="text-text-muted">×{c.finding_count}</span>
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </CardBody>
          </Card>
        )}

        {/* Findings */}
        <Card>
          <CardHeader title="Findings" subtitle={`${sortedFindings.length} total — click one for full evidence & remediation`} action={<ScrollText className="size-4 text-text-muted" />} />
          <CardBody className="space-y-2">
            {sortedFindings.map((f) => (
              <FindingRow key={`${f.name}-${entry.findings.indexOf(f)}`} finding={f} scanId={scanId!} index={entry.findings.indexOf(f)} />
            ))}
            {!sortedFindings.length && <p className="py-8 text-center text-sm text-text-muted">No findings.</p>}
          </CardBody>
        </Card>
      </div>
    </AppShell>
  )
}

function FindingRow({ finding, scanId, index }: { finding: ReportFinding; scanId: string; index: number }) {
  const isChain = finding.name.startsWith('ExploitChain_')

  return (
    <Link
      to={`/scan/${scanId}/finding/${index}`}
      className={cn(
        'flex items-center gap-3 rounded-lg border px-4 py-3 transition-colors hover:bg-surface-alt',
        isChain ? 'border-accent/40 bg-accent-soft/30' : 'border-border'
      )}
    >
      <SeverityBadge severity={finding.severity} />
      {isChain && <Badge tone="accent">Exploit Chain</Badge>}
      <div className="min-w-0 flex-1">
        <p className="truncate text-sm font-medium text-text">{finding.name.replace(/^ExploitChain_/, '').replace(/_/g, ' ')}</p>
        <p className="truncate text-xs text-text-muted">{finding.module}</p>
      </div>
      <span className="shrink-0 font-mono text-xs text-text-muted">{finding.cwe}</span>
      <div className="shrink-0 text-right">
        <p className="text-xs font-semibold text-text-secondary">CVSS {finding.cvss_score.toFixed(1)}</p>
        {typeof finding.confidence === 'number' && (
          <p
            className={cn(
              'font-mono text-[11px]',
              finding.confidence >= 90 ? 'text-success' : finding.confidence >= 72 ? 'text-high' : 'text-text-muted'
            )}
            title="How confident Nyxel is this finding is real, based on how it was detected"
          >
            {finding.confidence}% confidence
          </p>
        )}
      </div>
      <ChevronRight className="size-4 shrink-0 text-text-muted" />
    </Link>
  )
}
