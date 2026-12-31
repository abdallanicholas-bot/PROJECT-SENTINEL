import { useMemo, useState } from 'react'
import { CLASS, EventList, FindingRow } from '../components/Findings'
import { Button, Card, Empty, Facts, Notice, Page, SearchBox, Select, SeverityIcon, SeverityLabel, State, Tag } from '../components/ui'
import { api } from '../lib/api'
import { ago, plural, words } from '../lib/format'
import { go, useAction, useQuery } from '../lib/hooks'
import type { Finding, Investigation, RecommendationClass } from '../lib/types'
import { Reveal } from '../components/shared'

const MODULE = { performance: 'Performance', behavior: 'Behavior', software: 'Software', storage: 'Storage' }

function Case({ i }: { i: Investigation }) {
  const [open, setOpen] = useState(false)
  const [file, setFile] = useState<string>()
  const { busy, error, run } = useAction()
  return (
    <li className="rounded-lg border border-line bg-surface">
      <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="flex w-full items-start gap-3 rounded-lg p-4 text-left hover:bg-raised/50">
        <span className="mt-0.5">
          <SeverityIcon severity={i.severity} size={18} />
        </span>
        <span className="min-w-0 flex-1">
          <span className="block font-medium">{i.title}</span>
          <span className="mt-0.5 block text-[13px] text-muted">{i.summary}</span>
          <span className="mt-2 flex flex-wrap gap-1.5">
            {i.modules.map((m) => (
              <Tag key={m}>{MODULE[m]}</Tag>
            ))}
            <Tag>{plural(i.findings.length, 'finding')}</Tag>
          </span>
        </span>
        <span className="shrink-0 text-right">
          <span className="block text-lg font-semibold">{i.score}</span>
          <span className="block text-xs text-muted">of 100</span>
        </span>
      </button>
      {open && (
        <div className="space-y-5 border-t border-line p-4">
          <Facts
            items={[
              ['Severity', <SeverityLabel key="s" severity={i.severity} />],
              ['Confidence', words(i.confidence)],
              ['What is uncertain', i.uncertainty],
              ['Seen', `First ${ago(i.firstSeen).toLowerCase()}, last ${ago(i.lastSeen).toLowerCase()}`],
              ['Next steps', <ul key="n" className="list-disc pl-4">{i.nextSteps.map((n) => <li key={n}>{n}</li>)}</ul>],
            ]}
          />
          <div>
            <h3 className="mb-1 text-[13px] font-semibold">Findings</h3>
            <ul>
              {i.findings.map((f) => (
                <FindingRow key={f.id} finding={f} />
              ))}
            </ul>
          </div>
          <div>
            <h3 className="mb-1 text-[13px] font-semibold">Timeline</h3>
            <EventList events={i.timeline} gaps={i.gaps} empty="No related events were recorded." />
            <p className="mt-2 text-xs text-muted">In the order in which it happened. The order alone does not show that one thing caused the next.</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {i.appKey && <Button onClick={() => go('security', { app: i.appKey! })}>Open {i.appName ?? 'application'}</Button>}
            <Button busy={!!busy} onClick={async () => setFile(await run('export', () => api.exportInvestigation(i.id)))}>
              Export as JSON
            </Button>
            {file && <Reveal path={file} />}
          </div>
          {error && <Notice tone="error">{error}</Notice>}
        </div>
      )}
    </li>
  )
}

type Status = 'open' | 'dismissed' | 'resolved'

export function Investigations({ params }: { params: URLSearchParams }) {
  const linked = params.get('finding')
  const [text, setText] = useState('')
  const [status, setStatus] = useState<Status>('open')
  const [cls, setCls] = useState<'all' | RecommendationClass>('all')
  const cases = useQuery('investigations', api.investigations, { on: ['findings'] })
  const findings = useQuery('findings', api.findings, { on: ['findings'] })
  const rows = useMemo(() => {
    const q = text.trim().toLowerCase()
    return (findings.data ?? []).filter((f: Finding) => f.status === status && (cls === 'all' || f.class === cls) && (!q || [f.title, f.what, f.appName].some((v) => v?.toLowerCase().includes(q))))
  }, [findings.data, text, status, cls])
  const target = findings.data?.find((f) => f.id === linked)
  return (
    <Page title="Investigations" intro="Sentinel groups findings about the same application or moment, so you can see how they relate. A connection in time is not proof of a cause.">
      {target && (
        <Card title="From your notification">
          <ul>
            <FindingRow key={target.id} finding={target} startOpen />
          </ul>
        </Card>
      )}
      <State query={cases} empty={<Card><Empty>No open investigations.</Empty></Card>}>
        <ul className="space-y-3">
          {cases.data?.map((i) => (
            <Case key={i.id} i={i} />
          ))}
        </ul>
      </State>
      <Card title="All findings">
        <div className="mb-2 flex flex-wrap items-center gap-3">
          <SearchBox label="Search findings" value={text} onChange={setText} />
          <Select
            label="Status"
            value={status}
            onChange={setStatus}
            options={[
              ['open', 'Open'],
              ['dismissed', 'Dismissed'],
              ['resolved', 'Resolved'],
            ]}
          />
          <Select label="Class" value={cls} onChange={setCls} options={[['all', 'All'], ...(Object.entries(CLASS) as [RecommendationClass, string][])]} />
        </div>
        <State query={findings}>
          {rows.length ? (
            <ul>
              {rows.map((f) => (
                <FindingRow key={f.id} finding={f} />
              ))}
            </ul>
          ) : (
            <Empty>No findings match.</Empty>
          )}
        </State>
      </Card>
    </Page>
  )
}
