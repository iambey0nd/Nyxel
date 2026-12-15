import { useEffect, useRef, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import { useQuery, useMutation } from '@tanstack/react-query'
import { CheckCircle2, CircleDashed, FileText, Loader2, Square, XCircle } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody, CardHeader } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { ProgressBar, CircularProgress } from '../components/ui/Progress'
import { SeverityBadge } from '../components/ui/Badge'
import { StatusDot } from '../components/ui/Misc'
import { cn, formatDuration } from '../lib/utils'
import { api } from '../lib/api'
import type { ModuleStatus } from '../lib/types'

function moduleIcon(status: ModuleStatus['status']) {
  switch (status) {
    case 'Completed':
      return <CheckCircle2 className="size-4 text-success" />
    case 'Running':
      return <Loader2 className="size-4 animate-spin text-accent" />
    case 'Stopped':
      return <XCircle className="size-4 text-critical" />
    case 'Not Implemented':
      return <CircleDashed className="size-4 text-text-muted" />
    case 'Always Active':
      return <CheckCircle2 className="size-4 text-info" />
    default:
      return <CircleDashed className="size-4 text-text-muted" />
  }
}

export function LiveScanPage() {
  const { scanId } = useParams<{ scanId: string }>()
  const navigate = useNavigate()
  const [elapsed, setElapsed] = useState(0)
  const startedAt = useRef(Date.now())
  const logEndRef = useRef<HTMLDivElement>(null)

  const { data: status } = useQuery({
    queryKey: ['scan-status', scanId],
    queryFn: () => api.getStatus(scanId),
    refetchInterval: (query) => {
      const st = query.state.data?.status
      return st === 'running' ? 1500 : st === 'queued' ? 3000 : 4000
    },
  })

  const { data: logsData } = useQuery({
    queryKey: ['scan-logs', scanId],
    queryFn: () => api.getLogs(scanId),
    refetchInterval: status?.status === 'running' || status?.status === 'queued' ? 1500 : false,
  })

  const stopScan = useMutation({ mutationFn: () => api.stopScan(scanId) })

  // The clock starts when the scan does, not while it waits in the queue.
  const wasQueued = useRef(false)
  useEffect(() => {
    if (status?.status === 'queued') wasQueued.current = true
    if (status?.status !== 'running') return
    if (wasQueued.current) {
      startedAt.current = Date.now()
      wasQueued.current = false
    }
    const t = setInterval(() => setElapsed(Math.floor((Date.now() - startedAt.current) / 1000)), 1000)
    return () => clearInterval(t)
  }, [status?.status])

  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [logsData?.logs.length])

  const isDone = status?.status === 'completed' || status?.status === 'failed' || status?.status === 'stopped'
  const findingCounts = (status?.findings ?? []).reduce<Record<string, number>>((acc, f) => {
    acc[f.sev] = (acc[f.sev] || 0) + 1
    return acc
  }, {})

  return (
    <AppShell
      title={status?.codebase_filename || status?.target || 'Scan'}
      subtitle={scanId}
      actions={
        status?.status === 'running' || status?.status === 'queued' ? (
          <Button variant="danger" size="sm" icon={<Square className="size-3.5" />} onClick={() => stopScan.mutate()}>
            {status.status === 'queued' ? 'Cancel' : 'Stop Scan'}
          </Button>
        ) : isDone ? (
          <Button size="sm" icon={<FileText className="size-4" />} onClick={() => navigate(`/scan/${scanId}/report`)}>
            View Report
          </Button>
        ) : null
      }
    >
      <div className="space-y-5 pb-10">
        {/* Overview */}
        <Card>
          <CardBody className="flex flex-wrap items-center gap-8 py-6">
            <div className="relative flex items-center justify-center">
              <CircularProgress value={status?.progress ?? 0} size={72} />
              <span className="absolute text-sm font-bold text-text">{status?.progress ?? 0}%</span>
            </div>

            <div className="flex items-center gap-2">
              <StatusDot status={status?.status ?? 'idle'} />
              <span className="text-sm font-semibold capitalize text-text">
                {status?.status === 'queued' && status.queue_position
                  ? `Queued · #${status.queue_position} in line`
                  : status?.status ?? 'idle'}
              </span>
            </div>

            <Stat label="Elapsed" value={formatDuration(elapsed)} />
            <Stat label="Requests" value={String(status?.metrics.requests ?? 0)} />
            <Stat label="Endpoints" value={String(status?.metrics.endpoints ?? 0)} />
            <Stat label="Throughput" value={`${status?.metrics.throughput ?? 0}/s`} />

            <div className="ml-auto flex gap-2">
              {(['Critical', 'High', 'Medium', 'Low', 'Info'] as const).map(
                (sev) =>
                  findingCounts[sev] > 0 && (
                    <div key={sev} className="text-center">
                      <SeverityBadge severity={sev} size="sm" />
                      <p className="mt-1 text-lg font-bold text-text">{findingCounts[sev]}</p>
                    </div>
                  )
              )}
            </div>
          </CardBody>
        </Card>

        {status?.error && (
          <div className="rounded-lg border border-critical/30 bg-critical-soft px-4 py-3 text-sm text-critical">
            {status.error}
          </div>
        )}

        <div className="grid grid-cols-1 gap-5 lg:grid-cols-5">
          {/* Modules */}
          <Card className="lg:col-span-2">
            <CardHeader title="Modules" subtitle={`${status?.modules.length ?? 0} registered`} />
            <CardBody className="max-h-[480px] space-y-1 overflow-y-auto">
              {status?.modules.map((m) => (
                <div key={m.name} className="flex items-center gap-2.5 rounded-lg px-2 py-2 hover:bg-surface-alt">
                  {moduleIcon(m.status)}
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm text-text">{m.name}</p>
                    {m.status === 'Running' && <ProgressBar value={m.progress} className="mt-1" />}
                  </div>
                  <span
                    className={cn(
                      'shrink-0 text-xs font-medium',
                      m.status === 'Completed' && 'text-success',
                      m.status === 'Running' && 'text-accent',
                      m.status === 'Stopped' && 'text-critical',
                      (m.status === 'Not Implemented' || m.status === 'Queued') && 'text-text-muted'
                    )}
                  >
                    {m.status}
                  </span>
                </div>
              ))}
              {!status?.modules.length && <p className="py-8 text-center text-sm text-text-muted">Waiting for modules to register…</p>}
            </CardBody>
          </Card>

          {/* Live console */}
          <Card className="lg:col-span-3">
            <CardHeader title="Live Console" subtitle="Streaming scan output" />
            <CardBody>
              <div className="h-[440px] overflow-y-auto rounded-lg bg-[#0d1117] p-4 font-mono text-[12.5px] leading-relaxed text-[#d1d5db]">
                {(logsData?.logs ?? []).map((line, i) => (
                  <div key={i} className="whitespace-pre-wrap break-all">
                    <span className="select-none text-[#484f58]">{'>'}</span> {line}
                  </div>
                ))}
                {!logsData?.logs.length && <p className="text-[#6e7681]">Waiting for output…</p>}
                <div ref={logEndRef} />
              </div>
            </CardBody>
          </Card>
        </div>
      </div>
    </AppShell>
  )
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <p className="text-[11px] uppercase tracking-wide text-text-muted">{label}</p>
      <p className="text-lg font-bold text-text">{value}</p>
    </div>
  )
}
