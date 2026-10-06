import { useRef, useState, useEffect } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Send, MessageSquare, Sparkles } from 'lucide-react'
import ReactMarkdown from 'react-markdown'
import type { Components } from 'react-markdown'
import { AppShell } from '../components/layout/AppShell'
import { Select } from '../components/ui/Input'
import { Spinner } from '../components/ui/Misc'
import { cn } from '../lib/utils'
import { api, ApiError } from '../lib/api'
import type { ChatMessage } from '../lib/types'

const markdownComponents: Components = {
  p: ({ children }) => <p className="mb-2 last:mb-0">{children}</p>,
  h1: ({ children }) => <h3 className="mb-1.5 mt-3 text-sm font-semibold text-text first:mt-0">{children}</h3>,
  h2: ({ children }) => <h3 className="mb-1.5 mt-3 text-sm font-semibold text-text first:mt-0">{children}</h3>,
  h3: ({ children }) => <h4 className="mb-1.5 mt-3 text-sm font-semibold text-text first:mt-0">{children}</h4>,
  strong: ({ children }) => <strong className="font-semibold text-text">{children}</strong>,
  ul: ({ children }) => <ul className="mb-2 ml-4 list-disc space-y-1 last:mb-0">{children}</ul>,
  ol: ({ children }) => <ol className="mb-2 ml-4 list-decimal space-y-1 last:mb-0">{children}</ol>,
  li: ({ children }) => <li className="pl-0.5">{children}</li>,
  hr: () => <hr className="my-3 border-border" />,
  a: ({ children, href }) => (
    <a href={href} target="_blank" rel="noreferrer" className="text-accent-text underline">
      {children}
    </a>
  ),
  code: ({ className, children }) => {
    const isBlock = /language-/.test(className || '')
    if (isBlock) {
      return (
        <pre className="my-2 overflow-x-auto rounded-md border border-border bg-bg p-3 font-mono text-xs text-text">
          <code>{children}</code>
        </pre>
      )
    }
    return <code className="rounded bg-bg px-1 py-0.5 font-mono text-[13px] text-accent-text">{children}</code>
  },
}

export function ChatPage() {
  const { data: history } = useQuery({ queryKey: ['history'], queryFn: api.getHistory })
  const [scanId, setScanId] = useState<string>('')
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [input, setInput] = useState('')
  const bottomRef = useRef<HTMLDivElement>(null)

  const scanOptions = [
    { label: 'General security questions (no scan selected)', value: '' },
    ...(history ?? []).map((h) => ({
      label: `${h.target} — ${h.summary.total_findings} finding(s)`,
      value: h.scan_id,
    })),
  ]

  const send = useMutation({
    mutationFn: (text: string) => api.chat(text, messages, scanId || undefined),
    onSuccess: (res, text) => {
      setMessages((prev) => [...prev, { role: 'user', text }, { role: 'model', text: res.reply }])
      setInput('')
    },
  })

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [messages, send.isPending])

  function handleSend() {
    const text = input.trim()
    if (!text || send.isPending) return
    send.mutate(text)
  }

  return (
    <AppShell title="Chat" subtitle="Ask about a finding's risk, evidence, or how to fix it">
      <div className="flex h-[calc(100vh-140px)] flex-col rounded-xl border border-border bg-surface">
        <div className="border-b border-border p-3">
          <Select
            label="Ground answers in a scan"
            options={scanOptions}
            value={scanId}
            onChange={(e) => setScanId(e.target.value)}
            className="max-w-md"
          />
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto p-5">
          {messages.length === 0 && (
            <div className="flex h-full flex-col items-center justify-center text-center">
              <div className="flex size-12 items-center justify-center rounded-full bg-accent-soft text-accent-text">
                <MessageSquare className="size-5" />
              </div>
              <p className="mt-3 text-sm font-medium text-text">Ask the Nyxel Security Assistant</p>
              <p className="mt-1 max-w-sm text-xs text-text-muted">
                Pick a scan above to ground answers in its actual findings, or ask general security questions.
                Advisory only — it can't start, stop, or change anything.
              </p>
            </div>
          )}
          {messages.map((m, i) => (
            <div key={i} className={cn('flex', m.role === 'user' ? 'justify-end' : 'justify-start')}>
              <div
                className={cn(
                  'max-w-[75%] rounded-xl px-4 py-2.5 text-sm leading-relaxed',
                  m.role === 'user' ? 'whitespace-pre-wrap bg-accent text-white' : 'bg-surface-alt text-text'
                )}
              >
                {m.role === 'user' ? (
                  m.text
                ) : (
                  <ReactMarkdown components={markdownComponents}>{m.text}</ReactMarkdown>
                )}
              </div>
            </div>
          ))}
          {send.isPending && (
            <div className="flex justify-start">
              <div className="flex items-center gap-2 rounded-xl bg-surface-alt px-4 py-2.5 text-sm text-text-muted">
                <Spinner className="size-3.5" /> Thinking…
              </div>
            </div>
          )}
          {send.isError && (
            <div className="flex justify-start">
              <div className="max-w-[75%] rounded-xl border border-critical/30 bg-critical-soft px-4 py-2.5 text-sm text-critical">
                {send.error instanceof ApiError ? send.error.message : 'Something went wrong.'}
              </div>
            </div>
          )}
          <div ref={bottomRef} />
        </div>

        <div className="flex items-end gap-2 border-t border-border p-3">
          <textarea
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault()
                handleSend()
              }
            }}
            placeholder="Ask about this scan's findings…"
            rows={1}
            className="max-h-32 flex-1 resize-none rounded-lg border border-border bg-bg px-3 py-2.5 text-sm text-text placeholder:text-text-muted focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/20"
          />
          <button
            onClick={handleSend}
            disabled={!input.trim() || send.isPending}
            className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-accent text-white transition-colors hover:bg-accent-hover disabled:cursor-not-allowed disabled:opacity-50"
          >
            {send.isPending ? <Sparkles className="size-4 animate-pulse" /> : <Send className="size-4" />}
          </button>
        </div>
      </div>
    </AppShell>
  )
}
