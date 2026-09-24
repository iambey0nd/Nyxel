import type { ReactNode } from 'react'
import { Navigate } from 'react-router-dom'
import { AlertTriangle } from 'lucide-react'
import { useAuth } from '../lib/auth'
import { Spinner } from './ui/Misc'
import type { Role } from '../lib/types'

export function ProtectedRoute({ children, requireRole }: { children: ReactNode; requireRole?: Role[] }) {
  const { user, isLoading, authUnavailable } = useAuth()

  if (isLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-bg">
        <Spinner className="size-6" />
      </div>
    )
  }

  if (authUnavailable) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-bg px-4">
        <div className="max-w-sm text-center">
          <AlertTriangle className="mx-auto size-8 text-critical" />
          <p className="mt-3 text-sm font-semibold text-text">Authentication service unavailable</p>
          <p className="mt-1 text-xs text-text-muted">
            The backend couldn't reach its user database. Confirm Postgres is running
            (<code className="font-mono">docker compose -f docker-compose.dev.yml up -d</code>) and reload.
          </p>
        </div>
      </div>
    )
  }

  if (!user) {
    return <Navigate to="/login" replace />
  }

  if (requireRole && !requireRole.includes(user.role)) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-bg px-4">
        <div className="max-w-sm text-center">
          <AlertTriangle className="mx-auto size-8 text-text-muted" />
          <p className="mt-3 text-sm font-semibold text-text">You don't have access to this page</p>
          <p className="mt-1 text-xs text-text-muted">
            This requires the {requireRole.join(' or ')} role. You're signed in as {user.role}.
          </p>
        </div>
      </div>
    )
  }

  return <>{children}</>
}
