import { useQuery } from '@tanstack/react-query'
import { Sparkle } from 'lucide-react'
import { Card, CardBody, CardHeader } from '../ui/Card'
import { api } from '../../lib/api'
import type { LlmStatus } from '../../lib/types'

// Matches orchestrator.py's own preference order. The backend's
// ScanStartRequest.llm_provider defaults to "anthropic" -- if only Groq or
// only Ollama is actually configured server-side, sending that default
// unchanged makes "enable AI validation" silently do nothing (the
// orchestrator logs "no API key available... skipping" to a console the
// dashboard user never sees). Callers that start a scan must send this
// resolved value, not rely on the request model's own default.
export function resolvePreferredProvider(status: LlmStatus | undefined): 'anthropic' | 'groq' | 'ollama' {
  if (status?.anthropic) return 'anthropic'
  if (status?.groq) return 'groq'
  return 'ollama'
}

// Whether AI validation is offered at all depends on real server-side
// state (an API key, or a local Ollama install) -- checking the box and
// having it silently do nothing is its own small authenticity problem, so
// this reads /api/system/llm-status rather than always showing the option.
export function AIValidationToggle({
  enabled,
  setEnabled,
}: {
  enabled: boolean
  setEnabled: (v: boolean) => void
}) {
  const { data: status, isLoading } = useQuery({ queryKey: ['llm-status'], queryFn: api.getLlmStatus })

  if (isLoading) return null

  // A key-based provider (anthropic/groq) is either configured or it isn't
  // -- knowable server-side. Ollama needs no key, so the backend always
  // reports it as "offered," but whether a local server is actually
  // running is unknowable until a scan tries to reach it -- showing that
  // the same as a configured key would overstate how ready it actually is.
  const hasKeyedProvider = !!status && (status.anthropic || status.groq)
  const onlyOllama = !!status && !hasKeyedProvider && status.ollama

  if (!hasKeyedProvider && !onlyOllama) {
    return (
      <Card>
        <CardHeader title="AI-Assisted Validation" subtitle="Optional second opinion on each finding" action={<Sparkle className="size-4 text-text-muted" />} />
        <CardBody>
          <p className="text-xs text-text-muted">
            Not available on this server yet — set <code className="font-mono">ANTHROPIC_API_KEY</code> or{' '}
            <code className="font-mono">GROQ_API_KEY</code>, or run a local Ollama server, to enable it.
          </p>
        </CardBody>
      </Card>
    )
  }

  return (
    <Card>
      <CardHeader title="AI-Assisted Validation" subtitle="Optional second opinion on each finding" action={<Sparkle className="size-4 text-text-muted" />} />
      <CardBody className="space-y-2">
        <label className="flex items-start gap-3 text-sm">
          <input
            type="checkbox"
            checked={enabled}
            onChange={(e) => setEnabled(e.target.checked)}
            className="mt-0.5 size-4 shrink-0 accent-accent"
          />
          <span className="text-text-secondary">
            Have an LLM independently review each finding's actual evidence and flag any that look like a false
            positive before the report is finalized. Adds some time to report generation; never removes a finding
            on its own verdict alone — a disagreement is surfaced in the report, not hidden.
          </span>
        </label>
        {onlyOllama && (
          <p className="pl-7 text-xs text-text-muted">
            No API key configured — this will use a local Ollama server. If one isn't running, every finding comes
            back "unreviewed" rather than failing the scan.
          </p>
        )}
      </CardBody>
    </Card>
  )
}
