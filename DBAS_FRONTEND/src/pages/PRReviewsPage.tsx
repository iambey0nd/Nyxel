import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, Check, ChevronRight, Github, GitPullRequest, Webhook } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody, CardHeader } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Badge, SeverityBadge } from '../components/ui/Badge'
import { CodeBlock } from '../components/ui/CodeBlock'
import { Spinner, EmptyState } from '../components/ui/Misc'
import { api } from '../lib/api'
import { formatTimestamp } from '../lib/utils'

export function PRReviewsPage() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()

  const { data: status, isLoading: loadingStatus } = useQuery({ queryKey: ['github-status'], queryFn: api.getGithubStatus })
  const { data: history, isLoading: loadingHistory } = useQuery({ queryKey: ['history'], queryFn: api.getHistory })

  const connect = useMutation({
    mutationFn: api.getGithubInstallUrl,
    onSuccess: (res) => {
      window.location.href = res.install_url
    },
  })

  // A PR-triggered scan is tagged with this operator prefix in server.py's
  // _run_pr_review -- filtering by it separates automated PR reviews from
  // every other scan (dashboard-launched, CLI, etc.) in the same history.
  const prScans = useMemo(
    () => (history ?? []).filter((h) => h.operator?.startsWith('GitHub PR #')),
    [history]
  )

  const [showSetup, setShowSetup] = useState(false)

  const connected = !!status?.connected
  const webhookReady = !!status?.webhook_configured

  return (
    <AppShell title="PR Reviews" subtitle="Automated Code Review comments on every push to a pull request">
      {loadingStatus ? (
        <Card className="mb-6">
          <CardBody className="flex justify-center py-12">
            <Spinner className="size-6" />
          </CardBody>
        </Card>
      ) : (
        <div className="mb-6 grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Card>
            <CardHeader title="GitHub connection" action={<Github className="size-4 text-text-muted" />} />
            <CardBody className="space-y-3">
              {connected ? (
                <div className="flex items-center gap-2 text-sm text-success">
                  <Check className="size-4 shrink-0" />
                  Connected to {status?.connection?.account_login}
                </div>
              ) : (
                <>
                  <p className="text-sm text-text-secondary">
                    Connect a GitHub App installation to enable PR Reviews on your repos.
                  </p>
                  <Button
                    size="sm"
                    icon={<Github className="size-3.5" />}
                    onClick={() => connect.mutate()}
                    disabled={!status?.configured || connect.isPending}
                  >
                    Connect GitHub
                  </Button>
                  {!status?.configured && (
                    <p className="text-xs text-text-muted">
                      GitHub integration isn't configured on this server yet — see Settings.
                    </p>
                  )}
                </>
              )}
            </CardBody>
          </Card>

          <Card>
            <CardHeader title="Webhook" action={<Webhook className="size-4 text-text-muted" />} />
            <CardBody className="space-y-3">
              {webhookReady ? (
                <div className="flex items-center gap-2 text-sm text-success">
                  <Check className="size-4 shrink-0" />
                  Webhook configured — PR pushes will trigger a scan
                </div>
              ) : (
                <>
                  <div className="flex items-center gap-2 text-sm text-high">
                    <AlertTriangle className="size-4 shrink-0" />
                    Not configured yet
                  </div>
                  <Button size="sm" variant="secondary" onClick={() => setShowSetup((v) => !v)}>
                    {showSetup ? 'Hide setup steps' : 'Show setup steps'}
                  </Button>
                </>
              )}
            </CardBody>
          </Card>
        </div>
      )}

      {showSetup && !webhookReady && (
        <Card className="mb-6">
          <CardHeader title="Enable PR Reviews" />
          <CardBody className="space-y-3 text-sm text-text-secondary">
            <p>On your GitHub App's settings page (github.com/settings/apps/&lt;your-app-slug&gt;):</p>
            <ol className="list-decimal space-y-1.5 pl-5">
              <li>
                Under <strong>Webhook</strong>, check <strong>Active</strong>. Set the Webhook URL to your server's{' '}
                <code className="font-mono text-xs text-accent-text">/api/integrations/github/webhook</code> — GitHub's
                servers must be able to reach it, so a plain localhost address needs a tunnel (e.g. <code>ngrok http 8000</code>).
              </li>
              <li>
                Generate a secret (<code className="font-mono text-xs">openssl rand -hex 32</code>), paste it into{' '}
                <strong>Webhook secret</strong>, and set the same value as <code className="font-mono text-xs">GITHUB_WEBHOOK_SECRET</code>{' '}
                in the server's environment.
              </li>
              <li>
                Under <strong>Permissions</strong>, set <strong>Pull requests</strong> to <strong>Read & write</strong>.
              </li>
              <li>
                Under <strong>Subscribe to events</strong>, check <strong>Pull request</strong>.
              </li>
              <li>Save, then restart the Nyxel backend so it picks up the new environment variable.</li>
            </ol>
            <CodeBlock label="bash" code={'# generate a webhook secret\nopenssl rand -hex 32'} />
          </CardBody>
        </Card>
      )}

      <Card>
        <CardHeader title="Recent PR reviews" subtitle="Scans triggered automatically by a pull request push" />
        <CardBody className="p-0">
          {loadingHistory ? (
            <div className="flex justify-center py-12">
              <Spinner className="size-6" />
            </div>
          ) : prScans.length === 0 ? (
            <EmptyState
              icon={<GitPullRequest className="size-8" />}
              title="No PR reviews yet"
              description="Once the webhook is configured, a push to a pull request on a connected repo will show up here automatically."
            />
          ) : (
            <div className="divide-y divide-border">
              {prScans.map((scan) => {
                const counts = scan.summary
                return (
                  <button
                    key={scan.scan_id}
                    onClick={() => navigate(`/scan/${scan.scan_id}/report`)}
                    className="flex w-full items-center gap-4 px-5 py-3 text-left transition-colors hover:bg-surface-alt"
                  >
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-sm font-medium text-text">{scan.operator}</p>
                      <p className="truncate text-xs text-text-muted">
                        {scan.scope} · {formatTimestamp(scan.timestamp)}
                      </p>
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
    </AppShell>
  )
}
