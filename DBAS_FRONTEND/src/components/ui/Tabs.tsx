import { useState, type ReactNode } from 'react'
import { cn } from '../../lib/utils'

export function Tabs({
  tabs,
  defaultTab,
}: {
  tabs: { key: string; label: string; content: ReactNode }[]
  defaultTab?: string
}) {
  const [active, setActive] = useState(defaultTab || tabs[0]?.key)
  const activeTab = tabs.find((t) => t.key === active) ?? tabs[0]

  return (
    <div>
      <div className="flex gap-1 border-b border-border">
        {tabs.map((tab) => (
          <button
            key={tab.key}
            onClick={() => setActive(tab.key)}
            className={cn(
              'relative px-3 py-2 text-sm font-medium transition-colors',
              active === tab.key ? 'text-accent-text' : 'text-text-muted hover:text-text'
            )}
          >
            {tab.label}
            {active === tab.key && <span className="absolute inset-x-0 -bottom-px h-0.5 rounded-full bg-accent" />}
          </button>
        ))}
      </div>
      <div className="pt-4">{activeTab?.content}</div>
    </div>
  )
}
