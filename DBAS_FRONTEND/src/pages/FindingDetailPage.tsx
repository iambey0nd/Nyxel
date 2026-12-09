import { Link, useParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowLeft, EyeOff, FileCode2, Globe2, ShieldCheck, Undo2 } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { SeverityBadge, Badge } from '../components/ui/Badge'
import { Tabs } from '../components/ui/Tabs'
import { CodeBlock } from '../components/ui/CodeBlock'
import { Spinner, EmptyState } from '../components/ui/Misc'
import { api } from '../lib/api'
import type { AiValidation, PocEntry } from '../lib/types'

const AI_VERDICT: Record<string, { label: string; tone: 'success' | 'muted' | 'accent' }> = {
  CONFIRMED: { label: 'AI: Confirmed', tone: 'success' },
  FALSE_POSITIVE: { label: 'AI: Ruled out', tone: 'muted' },
  NEEDS_FOLLOW_UP: { label: 'AI: Needs follow-up', tone: 'accent' },
  UNCERTAIN: { label: 'AI: Needs follow-up', tone: 'accent' },
  UNVALIDATED: { label: 'AI: Not reviewed', tone: 'muted' },
}

function AiReview({ ai }: { ai: AiValidation }) {
  const verdict = AI_VERDICT[ai.verdict] ?? AI_VERDICT.NEEDS_FOLLOW_UP
  return (
    <div className="space-y-3 text-sm">
      <p className="text-xs text-text-muted">
        An independent AI review of this finding’s raw evidence. It can confirm a finding, rule it out only by naming
        the control that protects it, or leave it open for manual follow-up. It never changes the scanner’s results.
      </p>
      <Badge tone={verdict.tone}>{verdict.label.replace('AI: ', '')}</Badge>
      {ai.reasoning && <p className="text-text-secondary">{ai.reasoning}</p>}
      {ai.blocking_control && (
        <p className="text-text-secondary">
          <span className="font-semibold text-text">Protected by: </span>
          {ai.blocking_control}
        </p>
      )}
      {ai.severity_disputed && ai.suggested_severity && (
        <p className="text-text-secondary">
          <span className="font-semibold text-text">Severity: </span>
          the reviewer would rate this <strong>{ai.suggested_severity}</strong>
          {ai.severity_rationale ? ` — ${ai.severity_rationale}` : '.'}
        </p>
      )}
      {ai.next_step && (
        <p className="text-text-secondary">
          <span className="font-semibold text-text">Next step: </span>
          {ai.next_step}
        </p>
      )}
    </div>
  )
}

function requestAsCurl(evidence: PocEntry['request_data']): string {
  if (!evidence?.url) return ''
  const method = (evidence.method || 'GET').toUpperCase()
  const parts = [`curl -X ${method} '${evidence.url}'`]
  if (evidence.headers) {
    for (const [k, v] of Object.entries(evidence.headers)) parts.push(`  -H '${k}: ${v}'`)
  }
  if (evidence.cookies && Object.keys(evidence.cookies).length) {
    const cookieStr = Object.entries(evidence.cookies).map(([k, v]) => `${k}=${v}`).join('; ')
    parts.push(`  -b '${cookieStr}'`)
  }
  if (evidence.data) {
    const body = typeof evidence.data === 'string' ? evidence.data : JSON.stringify(evidence.data)
    parts.push(`  --data '${body}'`)
  }
  return parts.join(' \\\n')
}

export function FindingDetailPage() {
  const { scanId, findingIndex } = useParams<{ scanId: string; findingIndex: string }>()
  const index = Number(findingIndex)
  const queryClient = useQueryClient()

  const { data: entry, isLoading: loadingEntry } = useQuery({
    queryKey: ['history-item', scanId],
    queryFn: () => api.getHistoryItem(scanId!),
    enabled: !!scanId,
  })

  const { data: pocReport } = useQuery({
    queryKey: ['poc-report', scanId],
    queryFn: () => api.getPocReport(scanId),
    enabled: !!scanId,
    retry: false,
  })

  const { data: suppressionsData } = useQuery({
    queryKey: ['suppressions', entry?.target],
    queryFn: () => api.getSuppressions(entry!.target),
    enabled: !!entry?.target,
  })

  const suppress = useMutation({
    mutationFn: (status: 'false_positive' | 'accepted_risk') =>
      api.suppressFinding({
        target: entry!.target,
        vuln_name: entry!.findings[index].name,
        module: entry!.findings[index].module,
        severity: String(entry!.findings[index].severity),
        status,
      }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['suppressions', entry?.target] }),
  })

  const unsuppress = useMutation({
    mutationFn: (fingerprint: string) => api.unsuppressFinding(entry!.target, fingerprint),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['suppressions', entry?.target] }),
  })

  if (loadingEntry) {
    return (
      <AppShell title="Finding">
        <div className="flex justify-center py-24">
          <Spinner className="size-6" />
        </div>
      </AppShell>
    )
  }

  const finding = entry?.findings?.[index]
  if (!entry || !finding) {
    return (
      <AppShell title="Finding">
        <EmptyState title="Finding not found" description="This finding may belong to a different scan." />
      </AppShell>
    )
  }

  const evidence: PocEntry | undefined = pocReport?.[finding.module]?.find(
    (p) => p.vulnerability === finding.name && p.metric === finding.metric
  )
  const isChain = finding.name.startsWith('ExploitChain_')
  const title = finding.name.replace(/^ExploitChain_/, '').replace(/_/g, ' ')
  const currentSuppression = finding.fingerprint
    ? suppressionsData?.suppressions.find((s) => s.fingerprint === finding.fingerprint)
    : undefined

  const tabs = [
    {
      key: 'overview',
      label: 'Overview',
      content: (
        <div className="space-y-4">
          <div>
            <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-text-muted">Summary</p>
            <p className="text-sm leading-relaxed text-text-secondary">{finding.metric}</p>
          </div>
          <div>
            <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-text-muted">Vulnerability Class</p>
            <p className="text-sm leading-relaxed text-text-secondary">{finding.description}</p>
          </div>
          {evidence?.request_data?.url && (
            <div>
              <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-text-muted">Location</p>
              <p className="flex items-center gap-1.5 font-mono text-sm text-text">
                <Globe2 className="size-3.5 text-text-muted" />
                <Badge tone="muted">{evidence.request_data.method || 'GET'}</Badge>
                <span className="break-all">{evidence.request_data.url}</span>
              </p>
            </div>
          )}
        </div>
      ),
    },
    ...(evidence?.request_data?.url
      ? [
          {
            key: 'evidence',
            label: 'HTTP Evidence',
            content: (
              <div className="space-y-3">
                <p className="text-xs text-text-muted">
                  The exact request Nyxel sent that proved this finding — replayable evidence, not a simulated example.
                </p>
                <CodeBlock label="Reproduction (curl)" code={requestAsCurl(evidence.request_data)} />
              </div>
            ),
          },
        ]
      : []),
    ...(evidence?.py_content || evidence?.sh_content
      ? [
          {
            key: 'poc',
            label: 'PoC Script',
            content: (
              <div className="space-y-3">
                {evidence.sh_content && <CodeBlock label="poc.sh" code={evidence.sh_content} />}
                {evidence.py_content && <CodeBlock label="poc.py" code={evidence.py_content} />}
              </div>
            ),
          },
        ]
      : []),
    ...(finding.ai_validation
      ? [{ key: 'ai', label: 'AI Review', content: <AiReview ai={finding.ai_validation} /> }]
      : []),
    {
      key: 'remediation',
      label: 'Remediation',
      content: (
        <div className="space-y-3">
          <p className="text-sm font-semibold text-text">{finding.remediation.title}</p>
          <ul className="list-inside list-disc space-y-1.5 text-sm text-text-secondary">
            {finding.remediation.steps.map((step, i) => (
              <li key={i}>{step}</li>
            ))}
          </ul>
          {finding.remediation.references.length > 0 && (
            <div className="flex flex-wrap gap-x-4 gap-y-1 pt-2 text-xs text-text-muted">
              {finding.remediation.references.map((ref, i) => (
                <span key={i} className="flex items-center gap-1">
                  <FileCode2 className="size-3" />
                  {ref}
                </span>
              ))}
            </div>
          )}
        </div>
      ),
    },
    ...(Object.keys(finding.compliance || {}).length > 0
      ? [
          {
            key: 'compliance',
            label: 'Compliance',
            content: (
              <div className="space-y-3">
                {Object.entries(finding.compliance).map(([fw, controls]) => (
                  <div key={fw} className="flex flex-wrap items-center gap-2">
                    <span className="w-40 shrink-0 text-xs font-semibold text-text-muted">{fw.replace(/_/g, ' ')}</span>
                    <div className="flex flex-wrap gap-1.5">
                      {controls.map((c, i) => (
                        <Badge key={i} tone="muted">
                          {c}
                        </Badge>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            ),
          },
        ]
      : []),
  ]

  return (
    <AppShell title={title} subtitle={finding.module}>
      <div className="space-y-4 pb-10">
        <Link
          to={`/scan/${scanId}/report`}
          className="flex items-center gap-1.5 text-sm text-text-muted transition-colors hover:text-text"
        >
          <ArrowLeft className="size-3.5" />
          Back to Report
        </Link>

        <Card>
          <CardBody className="space-y-4 py-5">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={finding.severity} />
              {isChain && (
                <Badge tone="accent">
                  <ShieldCheck className="size-3" /> Exploit Chain
                </Badge>
              )}
              <Badge tone="muted">{finding.cwe}</Badge>
              <Badge tone="muted">CVSS {finding.cvss_score.toFixed(1)}</Badge>
              {typeof finding.confidence === 'number' && (
                <Badge tone={finding.confidence >= 90 ? 'success' : 'muted'}>
                  {finding.confidence}% confidence
                </Badge>
              )}
              {finding.ai_validation && (
                <Badge tone={(AI_VERDICT[finding.ai_validation.verdict] ?? AI_VERDICT.NEEDS_FOLLOW_UP).tone}>
                  {(AI_VERDICT[finding.ai_validation.verdict] ?? AI_VERDICT.NEEDS_FOLLOW_UP).label}
                </Badge>
              )}
              {currentSuppression && (
                <Badge tone="muted">
                  <EyeOff className="size-3" />
                  {currentSuppression.status === 'false_positive' ? 'Marked False Positive' : 'Accepted Risk'}
                </Badge>
              )}
            </div>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-xl font-bold text-text">{title}</h2>
              {finding.fingerprint && (
                <div className="flex gap-2">
                  {currentSuppression ? (
                    <Button
                      size="sm"
                      variant="secondary"
                      icon={<Undo2 className="size-3.5" />}
                      loading={unsuppress.isPending}
                      onClick={() => unsuppress.mutate(currentSuppression.fingerprint)}
                    >
                      Unsuppress
                    </Button>
                  ) : (
                    <>
                      <Button
                        size="sm"
                        variant="secondary"
                        icon={<EyeOff className="size-3.5" />}
                        loading={suppress.isPending}
                        onClick={() => suppress.mutate('false_positive')}
                      >
                        Mark False Positive
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        loading={suppress.isPending}
                        onClick={() => suppress.mutate('accepted_risk')}
                      >
                        Accept Risk
                      </Button>
                    </>
                  )}
                </div>
              )}
            </div>
            {currentSuppression?.note && (
              <p className="text-xs text-text-muted">Note: {currentSuppression.note}</p>
            )}
            <p className="text-xs text-text-muted">
              Marking this hides it from future scans of this target — the finding stays in this report, but a
              rescan won't report it again unless you unsuppress it.
            </p>
            <Tabs tabs={tabs} />
          </CardBody>
        </Card>
      </div>
    </AppShell>
  )
}
