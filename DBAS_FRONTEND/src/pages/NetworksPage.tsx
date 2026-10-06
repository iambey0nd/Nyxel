import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useMutation, useQuery } from '@tanstack/react-query'
import { ChevronRight, Network, Sparkles } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody, CardHeader } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { Badge, SeverityBadge } from '../components/ui/Badge'
import { Spinner, EmptyState } from '../components/ui/Misc'
import { AuthorizationCard, type AuthMode } from '../components/scan/AuthorizationCard'
import { AIValidationToggle, resolvePreferredProvider } from '../components/scan/AIValidationToggle'
import { api, ApiError } from '../lib/api'
import { formatTimestamp, hostnameOf, isPublicHostname } from '../lib/utils'

export function NetworksPage() {
  const navigate = useNavigate()
  const [host, setHost] = useState('')
  const [authMode, setAuthMode] = useState<AuthMode>('self')
  const [confirmAuthorized, setConfirmAuthorized] = useState('')
  const [authorizationPath, setAuthorizationPath] = useState('')
  const [llmValidate, setLlmValidate] = useState(false)
  const { data: llmStatus } = useQuery({ queryKey: ['llm-status'], queryFn: api.getLlmStatus })

  const { data: history, isLoading: loadingHistory } = useQuery({ queryKey: ['history'], queryFn: api.getHistory })

  // Every network scan's history entry lists "Network Scanner" as its sole
  // executed module (see server.py's run_scan_task NETWORK branch) -- same
  // modules_run filter Containers/PR Reviews use for their own scan types.
  const networkScans = useMemo(
    () => (history ?? []).filter((h) => h.modules_run?.includes('Network Scanner')),
    [history]
  )

  // A port scan is an active probe against a live host, same authorization
  // weight as a DAST scan -- a real internet-facing hostname needs verified
  // domain ownership, everything else (a bare IP, an internal/LAN address)
  // falls back to self-declared/signed-file authorization. See
  // NewScanPage.tsx for the identical pattern this mirrors.
  const targetHost = hostnameOf(host.trim())
  const isDomainTarget = host.trim().length > 0 && isPublicHostname(targetHost)
  const { data: domains } = useQuery({ queryKey: ['domains'], queryFn: api.listDomains, enabled: isDomainTarget })
  const matchedDomain = domains?.find((d) => d.hostname === targetHost)
  const domainVerified = !!matchedDomain?.verified

  const authorizationGiven = isDomainTarget
    ? domainVerified
    : (authMode === 'self' && confirmAuthorized.trim().length > 0) ||
      (authMode === 'file' && authorizationPath.trim().length > 0)

  const startScan = useMutation({
    mutationFn: () =>
      api.startScan({
        target: host.trim(),
        scan_mode: 'NETWORK',
        modules: ['Network Scanner'],
        confirm_authorized: !isDomainTarget && authMode === 'self' ? confirmAuthorized.trim() : undefined,
        authorization_path: !isDomainTarget && authMode === 'file' ? authorizationPath.trim() : undefined,
        llm_validate: llmValidate,
        llm_provider: resolvePreferredProvider(llmStatus),
      }),
    onSuccess: (res) => navigate(`/scan/${res.scan_id}`),
  })

  const canSubmit = host.trim().length > 0 && authorizationGiven && !startScan.isPending

  return (
    <AppShell title="Networks" subtitle="Port scan a host and flag services that are risky to expose directly">
      <div className="space-y-5 pb-10">
        <Card>
          <CardHeader title="Scan a host" subtitle="A single hostname or IP — not a CIDR range" action={<Network className="size-4 text-text-muted" />} />
          <CardBody className="space-y-3">
            <Input
              label="Host"
              placeholder="e.g. 192.168.1.10, scanme.nmap.org"
              value={host}
              onChange={(e) => setHost(e.target.value)}
            />
            <p className="text-xs text-text-muted">
              Requires <code className="font-mono">nmap</code> to be installed on the Nyxel server. Every open port is
              recorded, but only services that are inherently risky to expose directly (unauthenticated-by-default
              databases/admin APIs, plaintext remote-access protocols) are flagged as findings.
            </p>
          </CardBody>
        </Card>

        {isDomainTarget ? (
          <Card className={!domainVerified ? 'border-accent/40' : undefined}>
            <CardHeader title="Domain verification" subtitle="Required for a public hostname" />
            <CardBody>
              {domainVerified ? (
                <p className="text-sm text-success">'{targetHost}' is a verified domain.</p>
              ) : (
                <p className="text-sm text-text-secondary">
                  '{targetHost}' is a public hostname and must be registered and verified on the Domains page before
                  it can be scanned.
                </p>
              )}
            </CardBody>
          </Card>
        ) : host.trim().length > 0 ? (
          <AuthorizationCard
            authMode={authMode}
            setAuthMode={setAuthMode}
            confirmAuthorized={confirmAuthorized}
            setConfirmAuthorized={setConfirmAuthorized}
            authorizationPath={authorizationPath}
            setAuthorizationPath={setAuthorizationPath}
            authorizationGiven={authorizationGiven}
          />
        ) : null}

        <AIValidationToggle enabled={llmValidate} setEnabled={setLlmValidate} />

        {startScan.isError && (
          <div className="rounded-lg border border-critical/30 bg-critical-soft px-4 py-3 text-sm text-critical">
            {startScan.error instanceof ApiError ? startScan.error.message : 'Failed to start scan.'}
          </div>
        )}

        <div className="flex items-center justify-between rounded-xl border border-border bg-surface px-5 py-4">
          <p className="text-xs text-text-muted">
            {!host.trim()
              ? 'Enter a host to continue.'
              : !authorizationGiven
                ? isDomainTarget
                  ? 'Verify domain ownership before this host can be scanned.'
                  : 'Authorization is required before a scan can launch.'
                : `Ready to scan ${host.trim()}.`}
          </p>
          <Button size="lg" icon={<Sparkles className="size-4" />} disabled={!canSubmit} loading={startScan.isPending} onClick={() => startScan.mutate()}>
            Launch Scan
          </Button>
        </div>

        <Card>
          <CardHeader title="Recent network scans" />
          <CardBody className="p-0">
            {loadingHistory ? (
              <div className="flex justify-center py-12">
                <Spinner className="size-6" />
              </div>
            ) : networkScans.length === 0 ? (
              <EmptyState
                icon={<Network className="size-8" />}
                title="No network scans yet"
                description="Scan a host above to see exposed services here."
              />
            ) : (
              <div className="divide-y divide-border">
                {networkScans.map((scan) => {
                  const counts = scan.summary
                  return (
                    <button
                      key={scan.scan_id}
                      onClick={() => navigate(`/scan/${scan.scan_id}/report`)}
                      className="flex w-full items-center gap-4 px-5 py-3 text-left transition-colors hover:bg-surface-alt"
                    >
                      <div className="min-w-0 flex-1">
                        <p className="truncate text-sm font-medium text-text">{scan.target}</p>
                        <p className="truncate text-xs text-text-muted">{formatTimestamp(scan.timestamp)}</p>
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        {counts.critical > 0 && <SeverityBadge severity="Critical" size="sm" />}
                        {counts.high > 0 && <SeverityBadge severity="High" size="sm" />}
                        <Badge tone="neutral">{scan.findings.length} finding(s)</Badge>
                      </div>
                      <ChevronRight className="size-4 shrink-0 text-text-muted" />
                    </button>
                  )
                })}
              </div>
            )}
          </CardBody>
        </Card>
      </div>
    </AppShell>
  )
}
