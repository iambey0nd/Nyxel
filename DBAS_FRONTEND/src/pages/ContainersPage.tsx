import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Box, ChevronRight, Container, Sparkles } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody, CardHeader } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { Badge, SeverityBadge } from '../components/ui/Badge'
import { Spinner, EmptyState } from '../components/ui/Misc'
import { AIValidationToggle, resolvePreferredProvider } from '../components/scan/AIValidationToggle'
import { api, ApiError } from '../lib/api'
import { formatTimestamp } from '../lib/utils'

export function ContainersPage() {
  const navigate = useNavigate()
  const [image, setImage] = useState('')
  const [llmValidate, setLlmValidate] = useState(false)
  const { data: llmStatus } = useQuery({ queryKey: ['llm-status'], queryFn: api.getLlmStatus })

  const { data: history, isLoading: loadingHistory } = useQuery({ queryKey: ['history'], queryFn: api.getHistory })

  // Every container scan's history entry lists "Container Scanner" as its
  // sole executed module (see server.py's run_scan_task CONTAINER branch) --
  // the same modules_run-based filter PR Reviews uses for its own scan type.
  const containerScans = useMemo(
    () => (history ?? []).filter((h) => h.modules_run?.includes('Container Scanner')),
    [history]
  )

  const startScan = useMutation({
    mutationFn: () =>
      api.startScan({
        target: image.trim(),
        scan_mode: 'CONTAINER',
        modules: ['Container Scanner'],
        llm_validate: llmValidate,
        llm_provider: resolvePreferredProvider(llmStatus),
      }),
    onSuccess: (res) => navigate(`/scan/${res.scan_id}`),
  })

  const canSubmit = image.trim().length > 0 && !startScan.isPending

  return (
    <AppShell title="Containers" subtitle="Audit package vulnerabilities inside a Docker/OCI image">
      <Card className="mb-6">
        <CardHeader title="Scan an image" subtitle="Pulled from a registry, or already present in your local Docker/Podman daemon" action={<Container className="size-4 text-text-muted" />} />
        <CardBody className="space-y-3">
          <Input
            label="Image reference"
            placeholder="e.g. nginx:1.25-alpine, myregistry.io/myapp:latest"
            value={image}
            onChange={(e) => setImage(e.target.value)}
          />
          {startScan.isError && (
            <p className="text-xs text-critical">
              {startScan.error instanceof ApiError ? startScan.error.message : 'Failed to start scan.'}
            </p>
          )}
          <Button size="sm" icon={<Sparkles className="size-3.5" />} disabled={!canSubmit} loading={startScan.isPending} onClick={() => startScan.mutate()}>
            Launch Scan
          </Button>
          <p className="text-xs text-text-muted">
            Requires <code className="font-mono">trivy</code> to be installed on the Nyxel server. This audits what's
            actually baked into the built image — OS-level packages (base image + Dockerfile RUN steps) and any
            application dependency trivy finds already frozen into a layer — distinct from Supply Chain, which
            audits dependency MANIFESTS (package.json, requirements.txt, go.mod) in uploaded source.
          </p>
        </CardBody>
      </Card>

      <div className="mb-6">
        <AIValidationToggle enabled={llmValidate} setEnabled={setLlmValidate} />
      </div>

      <Card>
        <CardHeader title="Recent container scans" />
        <CardBody className="p-0">
          {loadingHistory ? (
            <div className="flex justify-center py-12">
              <Spinner className="size-6" />
            </div>
          ) : containerScans.length === 0 ? (
            <EmptyState
              icon={<Box className="size-8" />}
              title="No container scans yet"
              description="Scan an image above to see its package vulnerabilities here."
            />
          ) : (
            <div className="divide-y divide-border">
              {containerScans.map((scan) => {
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
    </AppShell>
  )
}
