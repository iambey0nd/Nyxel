import type { ReactNode } from 'react'
import { useMutation } from '@tanstack/react-query'
import { MailWarning } from 'lucide-react'
import { Sidebar } from './Sidebar'
import { Topbar } from './Topbar'
import { useAuth } from '../../lib/auth'
import { api, ApiError } from '../../lib/api'

/** Shown until a SaaS sign-up clicks the link in their verification email;
 * the backend refuses to start scans until then. */
function VerifyEmailBanner() {
  const { user } = useAuth()
  const resend = useMutation({ mutationFn: api.resendVerification })
  if (!user || user.email_verified) return null
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-border bg-medium-soft px-6 py-2 text-xs text-text">
      <MailWarning className="size-4 shrink-0 text-medium" />
      <span className="min-w-0 flex-1">
        Verify your email address to start running scans. We sent a link to <strong>{user.email}</strong>.
      </span>
      {resend.isSuccess ? (
        <span className="text-text-muted">Sent. Check your inbox.</span>
      ) : (
        <button
          type="button"
          onClick={() => resend.mutate()}
          disabled={resend.isPending}
          className="font-medium text-accent hover:underline disabled:opacity-50"
        >
          Resend email
        </button>
      )}
      {resend.isError && (
        <span className="text-critical">
          {resend.error instanceof ApiError ? resend.error.message : 'Could not resend.'}
        </span>
      )}
    </div>
  )
}

export function AppShell({
  title,
  subtitle,
  actions,
  children,
}: {
  title: string
  subtitle?: string
  actions?: ReactNode
  children: ReactNode
}) {
  return (
    <div className="flex h-screen bg-bg">
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <VerifyEmailBanner />
        <Topbar title={title} subtitle={subtitle} actions={actions} />
        <main className="flex-1 overflow-y-auto p-6">
          <div className="mx-auto max-w-6xl">{children}</div>
        </main>
      </div>
    </div>
  )
}
