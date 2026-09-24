import { ShieldAlert } from 'lucide-react'
import { Card, CardBody, CardHeader } from '../ui/Card'
import { Input } from '../ui/Input'
import { cn } from '../../lib/utils'

export type AuthMode = 'self' | 'file'

export function AuthorizationCard({
  authMode,
  setAuthMode,
  confirmAuthorized,
  setConfirmAuthorized,
  authorizationPath,
  setAuthorizationPath,
  authorizationGiven,
}: {
  authMode: AuthMode
  setAuthMode: (mode: AuthMode) => void
  confirmAuthorized: string
  setConfirmAuthorized: (v: string) => void
  authorizationPath: string
  setAuthorizationPath: (v: string) => void
  authorizationGiven: boolean
}) {
  return (
    <Card className={cn(!authorizationGiven && 'border-accent/40')}>
      <CardHeader
        title="Engagement Authorization"
        subtitle="Required — every scan must be traceable to explicit authorization"
        action={<ShieldAlert className="size-4 text-accent" />}
      />
      <CardBody className="space-y-3">
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => setAuthMode('self')}
            className={cn(
              'flex-1 rounded-lg border px-3 py-2 text-left text-sm transition-colors',
              authMode === 'self' ? 'border-accent bg-accent-soft' : 'border-border hover:bg-surface-alt'
            )}
          >
            <span className="font-medium text-text">Self-declared</span>
            <span className="block text-xs text-text-muted">Ad-hoc / infra you own</span>
          </button>
          <button
            type="button"
            onClick={() => setAuthMode('file')}
            className={cn(
              'flex-1 rounded-lg border px-3 py-2 text-left text-sm transition-colors',
              authMode === 'file' ? 'border-accent bg-accent-soft' : 'border-border hover:bg-surface-alt'
            )}
          >
            <span className="font-medium text-text">Signed engagement file</span>
            <span className="block text-xs text-text-muted">Client engagement with scope</span>
          </button>
        </div>

        {authMode === 'self' ? (
          <Input
            label="Why are you authorized to test this target?"
            placeholder='e.g. "own local staging infra"'
            value={confirmAuthorized}
            onChange={(e) => setConfirmAuthorized(e.target.value)}
          />
        ) : (
          <Input
            label="Path to signed authorization JSON"
            placeholder="config/auth_client_q4.json"
            value={authorizationPath}
            onChange={(e) => setAuthorizationPath(e.target.value)}
          />
        )}
      </CardBody>
    </Card>
  )
}
