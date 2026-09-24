import type { ReactNode } from 'react'
import { cn, severityColorVars } from '../../lib/utils'

export function SeverityBadge({ severity, size = 'md' }: { severity: string; size?: 'sm' | 'md' }) {
  const { fg, bg } = severityColorVars(severity)
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-md font-semibold',
        bg,
        fg,
        size === 'sm' ? 'px-1.5 py-0.5 text-[10px] tracking-wide uppercase' : 'px-2 py-0.5 text-xs'
      )}
    >
      {severity}
    </span>
  )
}

export function Badge({
  children,
  tone = 'neutral',
  className,
}: {
  children: ReactNode
  tone?: 'neutral' | 'accent' | 'success' | 'muted'
  className?: string
}) {
  const toneClasses: Record<string, string> = {
    neutral: 'bg-surface-alt text-text-secondary border border-border',
    accent: 'bg-accent-soft text-accent-text',
    success: 'bg-success-soft text-success',
    muted: 'bg-surface-alt text-text-muted',
  }
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-xs font-medium',
        toneClasses[tone],
        className
      )}
    >
      {children}
    </span>
  )
}
