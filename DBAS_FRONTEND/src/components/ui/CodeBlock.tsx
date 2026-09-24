import { useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { cn } from '../../lib/utils'

export function CodeBlock({
  label,
  code,
  language,
  className,
}: {
  label?: string
  code: string
  language?: string
  className?: string
}) {
  const [copied, setCopied] = useState(false)

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(code)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch {
      // clipboard API unavailable — silently ignore, copy button just won't confirm
    }
  }

  return (
    <div className={cn('overflow-hidden rounded-lg border border-border', className)}>
      {(label || true) && (
        <div className="flex items-center justify-between border-b border-[#1f2937] bg-[#161b22] px-3 py-1.5">
          <span className="font-mono text-[11px] text-[#8b949e]">{label || language || 'code'}</span>
          <button
            onClick={handleCopy}
            className="flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-[#8b949e] transition-colors hover:bg-white/10 hover:text-white"
          >
            {copied ? <Check className="size-3" /> : <Copy className="size-3" />}
            {copied ? 'Copied' : 'Copy'}
          </button>
        </div>
      )}
      <pre className="max-h-96 overflow-auto bg-[#0d1117] p-3 text-[12.5px] leading-relaxed text-[#d1d5db]">
        <code className="font-mono whitespace-pre-wrap break-all">{code}</code>
      </pre>
    </div>
  )
}
