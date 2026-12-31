import { ChevronRight } from 'lucide-react'
import { useState } from 'react'
import { api } from '../lib/api'
import { ago, dateTime, words } from '../lib/format'
import { go, useAction } from '../lib/hooks'
import type { Finding, RecommendationClass, SentinelEvent } from '../lib/types'
import { Button, Empty, Facts, Notice, SeverityIcon, SeverityLabel, Tag } from './ui'

export const CLASS: Record<RecommendationClass, string> = { informational: 'Informational', recommended: 'Recommended', requires_attention: 'Requires attention' }

const TARGET: Record<Finding['module'], [string, string]> = {
  performance: ['performance', 'Open Performance'],
  behavior: ['security', 'Open Application Security'],
  software: ['software', 'Open Software & Vulnerabilities'],
  storage: ['storage', 'Open Storage & Cleanup'],
}

const List = ({ items }: { items: string[] }) => (
  <ul className="list-disc space-y-0.5 pl-4">
    {items.map((e) => (
      <li key={e}>{e}</li>
    ))}
  </ul>
)

/** One finding: what happened, why it matters, the evidence, how sure Sentinel is and what to do. */
export function FindingRow({ finding: f, link = true, startOpen = false }: { finding: Finding; link?: boolean; startOpen?: boolean }) {
  const [open, setOpen] = useState(startOpen)
  const { busy, error, run } = useAction()
  const [page, label] = TARGET[f.module]
  return (
    <li className="border-b border-line/60 last:border-0">
      <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="flex w-full items-center gap-3 rounded px-1 py-2.5 text-left hover:bg-raised">
        <SeverityIcon severity={f.severity} />
        <span className="min-w-0 flex-1">
          <span className="block text-[13px] font-medium">{f.title}</span>
          <span className="block truncate text-xs text-muted">{f.what}</span>
        </span>
        {f.status !== 'open' && <Tag>{words(f.status)}</Tag>}
        <span className="text-xs text-muted max-md:hidden">{CLASS[f.class]}</span>
        <ChevronRight size={16} aria-hidden className={`shrink-0 text-muted ${open ? 'rotate-90' : ''}`} />
      </button>
      {open && (
        <div className="space-y-3 pt-2 pr-2 pb-4 pl-8 text-[13px]">
          <Facts
            items={[
              ['What happened', f.what],
              ['Why it matters', f.why],
              f.evidence.length > 0 && ['Evidence', <List key="e" items={f.evidence} />],
              ['Severity', <SeverityLabel key="s" severity={f.severity} />],
              ['Confidence', `${words(f.confidence)}. ${f.basis === 'observed' ? 'Sentinel measured this directly.' : "This is Sentinel's interpretation of what it measured."}`],
              ['Score', `${f.score} of 100 (${f.scoreParts.map((p) => `${p.label} ${p.value > 0 ? '+' : ''}${Math.round(p.value)}`).join(', ')})`],
              f.nextSteps.length > 0 && ['Next steps', <List key="n" items={f.nextSteps} />],
              ['Seen', `First ${dateTime(f.firstSeen)}, last ${ago(f.lastSeen).toLowerCase()}`],
            ]}
          />
          {error && <Notice tone="error">{error}</Notice>}
          <div className="flex flex-wrap gap-2">
            {f.appKey && link && <Button onClick={() => go('security', { app: f.appKey! })}>Open {f.appName ?? 'application'}</Button>}
            {link && <Button onClick={() => go(page)}>{label}</Button>}
            {f.status === 'open' && (
              <Button kind="quiet" busy={busy === 'status'} onClick={() => run('status', () => api.setFindingStatus(f.id, 'dismissed'))}>
                Dismiss
              </Button>
            )}
            {f.status === 'dismissed' && (
              <Button kind="quiet" busy={busy === 'status'} onClick={() => run('status', () => api.setFindingStatus(f.id, 'open'))}>
                Show again
              </Button>
            )}
          </div>
        </div>
      )}
    </li>
  )
}

export function FindingList({ findings, empty, link }: { findings: Finding[]; empty: string; link?: boolean }) {
  if (!findings.length) return <Empty>{empty}</Empty>
  return (
    <ul>
      {findings.map((f) => (
        <FindingRow key={f.id} finding={f} link={link} />
      ))}
    </ul>
  )
}

export function EventList({ events, empty = 'Nothing has been recorded yet.' }: { events: SentinelEvent[]; empty?: string }) {
  if (!events.length) return <Empty>{empty}</Empty>
  return (
    <ol className="text-[13px]">
      {events.map((e) => (
        <li key={e.id} className="flex items-start gap-3 border-b border-line/60 py-2 last:border-0">
          <time dateTime={new Date(e.ts).toISOString()} className="w-28 shrink-0 text-xs leading-5 text-muted tabular-nums">
            {dateTime(e.ts)}
          </time>
          <span className="mt-0.5">
            <SeverityIcon severity={e.severity} size={14} />
          </span>
          <span className="min-w-0">
            <span className="block">{e.title}</span>
            <span className="block text-xs break-words text-muted">{e.detail}</span>
          </span>
        </li>
      ))}
    </ol>
  )
}
