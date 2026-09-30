import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plug, Plus, Send, Slack, Trash2, Webhook } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody, CardHeader } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Input, Select } from '../components/ui/Input'
import { Badge } from '../components/ui/Badge'
import { Spinner, EmptyState } from '../components/ui/Misc'
import { api, ApiError } from '../lib/api'
import { formatTimestamp } from '../lib/utils'
import type { NotificationIntegrationType, Severity } from '../lib/types'

const SEVERITY_OPTIONS: { label: string; value: Severity }[] = [
  { label: 'Any finding (Info+)', value: 'Info' },
  { label: 'Low and above', value: 'Low' },
  { label: 'Medium and above', value: 'Medium' },
  { label: 'High and above', value: 'High' },
  { label: 'Critical only', value: 'Critical' },
]

const TYPE_OPTIONS: { label: string; value: NotificationIntegrationType }[] = [
  { label: 'Slack (incoming webhook)', value: 'slack' },
  { label: 'Generic webhook (JSON POST)', value: 'webhook' },
]

function TypeIcon({ type }: { type: NotificationIntegrationType }) {
  return type === 'slack' ? <Slack className="size-4 text-text-muted" /> : <Webhook className="size-4 text-text-muted" />
}

export function IntegrationsPage() {
  const queryClient = useQueryClient()
  const { data: integrations, isLoading } = useQuery({ queryKey: ['notification-integrations'], queryFn: api.listNotificationIntegrations })

  const [showForm, setShowForm] = useState(false)
  const [type, setType] = useState<NotificationIntegrationType>('webhook')
  const [name, setName] = useState('')
  const [url, setUrl] = useState('')
  const [minSeverity, setMinSeverity] = useState<Severity>('Medium')
  const [formError, setFormError] = useState('')

  const create = useMutation({
    mutationFn: () => api.createNotificationIntegration(type, name, url, minSeverity),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['notification-integrations'] })
      setShowForm(false)
      setName('')
      setUrl('')
      setFormError('')
    },
    onError: (e) => setFormError(e instanceof ApiError ? e.message : 'Failed to create integration.'),
  })

  const remove = useMutation({
    mutationFn: (id: string) => api.deleteNotificationIntegration(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['notification-integrations'] }),
  })

  const toggleActive = useMutation({
    mutationFn: ({ id, active }: { id: string; active: boolean }) => api.updateNotificationIntegration(id, { active }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['notification-integrations'] }),
  })

  // The server persists last_status/last_error/last_triggered_at on the
  // integration itself regardless of whether the test succeeded or failed
  // (see integrations_router.py's test_integration) -- refetching on BOTH
  // outcomes, not just success, is what makes that persisted state (shown
  // in its own line below the URL) actually reflect the test that was just
  // run, instead of silently going stale on a failed test.
  const test = useMutation({
    mutationFn: (id: string) => api.testNotificationIntegration(id),
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['notification-integrations'] }),
  })

  function handleCreate() {
    setFormError('')
    if (!name.trim() || !url.trim()) {
      setFormError('Name and URL are both required.')
      return
    }
    if (!url.startsWith('http://') && !url.startsWith('https://')) {
      setFormError('URL must start with http:// or https://')
      return
    }
    create.mutate()
  }

  return (
    <AppShell
      title="Integrations"
      subtitle="Get notified in Slack or your own systems when a scan completes"
      actions={
        !showForm && (
          <Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => setShowForm(true)}>
            Add Integration
          </Button>
        )
      }
    >
      {showForm && (
        <Card className="mb-6">
          <CardHeader title="New Integration" />
          <CardBody className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Select label="Type" options={TYPE_OPTIONS} value={type} onChange={(e) => setType(e.target.value as NotificationIntegrationType)} />
              <Input label="Name" placeholder="e.g. Security channel" value={name} onChange={(e) => setName(e.target.value)} />
            </div>
            <Input
              label={type === 'slack' ? 'Slack incoming webhook URL' : 'Webhook URL'}
              placeholder="https://hooks.slack.com/services/..."
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
            <Select
              label="Notify when"
              hint="Only fires when a scan's highest severity finding meets this threshold"
              options={SEVERITY_OPTIONS}
              value={minSeverity}
              onChange={(e) => setMinSeverity(e.target.value as Severity)}
            />
            {formError && <p className="text-xs text-critical">{formError}</p>}
            <div className="flex gap-2 pt-1">
              <Button size="sm" onClick={handleCreate} loading={create.isPending}>
                Save
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setShowForm(false)}>
                Cancel
              </Button>
            </div>
          </CardBody>
        </Card>
      )}

      <Card>
        <CardBody className="p-0">
          {isLoading ? (
            <div className="flex justify-center py-16">
              <Spinner className="size-6" />
            </div>
          ) : !integrations || integrations.length === 0 ? (
            <EmptyState
              icon={<Plug className="size-8" />}
              title="No integrations yet"
              description="Add a Slack webhook or a generic endpoint to get notified automatically when a scan finds something."
            />
          ) : (
            <div className="divide-y divide-border">
              {integrations.map((i) => (
                <div key={i.id} className="flex items-center gap-4 px-5 py-3.5">
                  <TypeIcon type={i.type} />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <p className="truncate text-sm font-medium text-text">{i.name}</p>
                      {!i.active && <Badge tone="muted">Paused</Badge>}
                    </div>
                    <p className="truncate text-xs text-text-muted">{i.url}</p>
                    <p className="text-[11px] text-text-muted">
                      Notifies on {i.min_severity}+ ·{' '}
                      {i.last_triggered_at ? (
                        <>
                          last fired {formatTimestamp(i.last_triggered_at)} (
                          <span className={i.last_status === 'success' ? 'text-success' : 'text-critical'}>{i.last_status}</span>)
                        </>
                      ) : (
                        'never fired yet'
                      )}
                    </p>
                    {i.last_error && <p className="text-[11px] text-critical">{i.last_error}</p>}
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <Button size="sm" variant="secondary" icon={<Send className="size-3.5" />} onClick={() => test.mutate(i.id)} loading={test.isPending}>
                      Test
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => toggleActive.mutate({ id: i.id, active: !i.active })}
                    >
                      {i.active ? 'Pause' : 'Resume'}
                    </Button>
                    <Button size="sm" variant="ghost" icon={<Trash2 className="size-3.5" />} onClick={() => remove.mutate(i.id)} />
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardBody>
      </Card>
    </AppShell>
  )
}
