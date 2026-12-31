import { useMemo, useState } from 'react'
import { RecordDialog } from '../components/ActionDialog'
import { CLASS, FindingRow } from '../components/Findings'
import { Table, type Column } from '../components/Table'
import { Button, Card, Checkbox, Empty, Facts, Notice, Page, SearchBox, Section, Select, State, Tabs, Tag } from '../components/ui'
import { CATEGORY, RISK, STATUS } from '../lib/actions'
import { api } from '../lib/api'
import { ago, count, dateTime, plural } from '../lib/format'
import { go, useAction, useQuery } from '../lib/hooks'
import type { ActionDef, ActionRecord, ActionStatus, CenterFinding, FindingStatus, MaintenanceRule, Module, RecommendationClass, Severity } from '../lib/types'

const MODULE: Record<Module, string> = { performance: 'Performance', behavior: 'Security', software: 'Software', storage: 'Storage' }
const RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 }

const Number_ = ({ label, value, onClick, tone }: { label: string; value: number; onClick: () => void; tone?: string }) => (
  <button type="button" onClick={onClick} className="min-w-0 self-start rounded-md px-2 py-1.5 text-left hover:bg-raised">
    <span className={`block text-xl font-semibold tabular-nums ${value && tone ? tone : ''}`}>{count(value)}</span>
    <span className="block text-xs text-muted">{label}</span>
  </button>
)

export interface Filters {
  text: string
  severity: 'all' | Severity
  module: 'all' | Module
  status: FindingStatus | 'acknowledged' | 'investigating'
  cls: 'all' | RecommendationClass
  actionable: boolean
  days: string
}

export function filterFindings(all: CenterFinding[], f: Filters, now = Date.now()): CenterFinding[] {
  const q = f.text.trim().toLowerCase()
  return all.filter(
    (x) =>
      (f.status === 'acknowledged' || f.status === 'investigating' ? x.status === 'open' && x.review === f.status : x.status === f.status) &&
      (f.severity === 'all' || RANK[x.severity] >= RANK[f.severity]) &&
      (f.module === 'all' || x.module === f.module) &&
      (f.cls === 'all' || x.class === f.cls) &&
      (!f.actionable || x.suggestions.length > 0) &&
      (f.days === 'all' || now - x.lastSeen <= Number(f.days) * 86_400_000) &&
      (!q || [x.title, x.what, x.appName].some((v) => v?.toLowerCase().includes(q))),
  )
}

const START: Filters = { text: '', severity: 'all', module: 'all', status: 'open', cls: 'all', actionable: false, days: 'all' }

const HISTORY: Column<ActionRecord>[] = [
  { key: 'when', label: 'When', value: (a) => a.created, render: (a) => dateTime(a.created) },
  { key: 'name', label: 'Action', value: (a) => a.name },
  { key: 'target', label: 'Applies to', value: (a) => a.target, wide: true },
  { key: 'status', label: 'Status', value: (a) => STATUS[a.status][0], render: (a) => <Tag tone={STATUS[a.status][1]}>{STATUS[a.status][0]}</Tag> },
  { key: 'risk', label: 'Risk', value: (a) => RISK[a.risk][0], wide: true },
  { key: 'result', label: 'Result', long: true, value: (a) => a.error ?? a.verification ?? a.result, render: (a) => a.error ?? a.verification ?? a.result ?? <span className="text-muted">None yet</span>, wide: true },
]

export function ActionHistory({ actions, onOpen, empty = 'Nothing has been changed with Sentinel yet.' }: { actions: ActionRecord[]; onOpen: (a: ActionRecord) => void; empty?: string }) {
  return <Table label="Action history" columns={HISTORY} rows={actions} rowKey={(a) => a.id} sort={{ key: 'when', desc: true }} onOpen={onOpen} openLabel={(a) => a.name} empty={empty} page={50} />
}

const UNIT: Record<MaintenanceRule['kind'], [string, string]> = {
  storage_free: ['Free space below', '%'],
  high_memory: ['Memory use from', '%'],
  repeated_crashes: ['Crashes in seven days from', 'crashes'],
  new_startup: ['New entries from', 'entries'],
  update_available: ['Updates from', 'updates'],
  stale_vulnerabilities: ['Older than', 'days'],
}

function Rule({ r, onSave }: { r: MaintenanceRule; onSave: (r: MaintenanceRule) => Promise<unknown> }) {
  const [draft, setDraft] = useState(r)
  const { busy, error, run } = useAction()
  const changed = draft.threshold !== r.threshold || draft.quietHours !== r.quietHours || draft.name !== r.name
  const number = (label: string, unit: string, value: number, set: (n: number) => void) => (
    <label className="inline-flex items-center gap-2">
      <span className="text-muted">{label}</span>
      <input type="number" value={Number.isNaN(value) ? '' : value} onChange={(e) => set(e.target.valueAsNumber)} className="w-20 rounded-md border border-line bg-surface px-2 py-1 tabular-nums" />
      <span className="text-muted">{unit}</span>
    </label>
  )
  return (
    <li className="space-y-2 border-b border-line/60 py-3 text-[13px] last:border-0">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Checkbox checked={r.enabled} disabled={!!busy} onChange={(enabled) => void run('save', () => onSave({ ...r, enabled }))}>
          <span className="font-medium">{r.name}</span>
        </Checkbox>
        <span className="text-xs text-muted">{r.lastTriggered ? `Last ${ago(r.lastTriggered).toLowerCase()}: ${r.lastMessage}` : 'Has not triggered yet'}</span>
      </div>
      <div className="flex flex-wrap items-center gap-4 pl-6">
        {number(UNIT[r.kind][0], UNIT[r.kind][1], draft.threshold, (threshold) => setDraft({ ...draft, threshold }))}
        {number('Then quiet for', 'hours', draft.quietHours, (quietHours) => setDraft({ ...draft, quietHours }))}
        {changed && (
          <Button busy={!!busy} onClick={() => run('save', () => onSave(draft))}>
            Save
          </Button>
        )}
      </div>
      {error && <Notice tone="error">{error}</Notice>}
    </li>
  )
}

function Rules() {
  const q = useQuery('rules', api.rules, { on: ['events'] })
  const save = async (r: MaintenanceRule) => {
    await api.saveRules((q.data ?? []).map((x) => (x.id === r.id ? r : x)))
    await q.reload()
  }
  return (
    <State query={q}>
      <p className="py-3 text-xs text-muted">A rule only tells you something. It never changes this computer. Each time a rule speaks, it is written to the event history.</p>
      <ul>{q.data?.map((r) => <Rule key={`${r.id}:${r.threshold}:${r.quietHours}`} r={r} onSave={save} />)}</ul>
    </State>
  )
}

const ADMIN: Record<ActionDef['administrator'], string> = { none: 'Not needed', sometimes: 'Sometimes', always: 'Always asked for' }

function Definitions() {
  const q = useQuery('definitions', api.actionDefinitions)
  return (
    <State query={q}>
      <p className="py-3 text-xs text-muted">This is the complete list. Sentinel cannot run any other change, and none of them runs without your confirmation.</p>
      {q.data?.map((d) => (
        <Section key={d.id} title={d.name}>
          <p className="mb-2 text-[13px]">{d.description}</p>
          <Facts
            items={[
              ['Risk', RISK[d.risk][0]],
              ['Administrator rights', ADMIN[d.administrator]],
              ['Check afterwards', d.verification],
              [d.reversible ? 'Undo' : 'No undo', d.rollback],
            ]}
          />
        </Section>
      ))}
    </State>
  )
}

type Tab = 'findings' | 'history' | 'rules' | 'about'

export function ActionCenter({ params }: { params: URLSearchParams }) {
  const [tab, setTab] = useState<Tab>((params.get('tab') as Tab | null) ?? 'findings')
  const [f, setF] = useState(START)
  const [status, setStatus] = useState<'all' | ActionStatus>('all')
  const [category, setCategory] = useState('all')
  const [open, setOpen] = useState<string>()
  const q = useQuery('center', api.actionCenter, { on: ['findings', 'actions'] })
  const health = useQuery('status', api.status, { every: 15_000 })
  const d = q.data
  const shown = useMemo(() => filterFindings(d?.findings ?? [], f), [d, f])
  const history = (d?.actions ?? []).filter((a) => (status === 'all' || a.status === status) && (category === 'all' || a.category === category))
  const selected = d?.actions.find((a) => a.id === open)
  const set = (change: Partial<Filters>) => setF((x) => ({ ...x, ...change }))
  const findings = (change: Partial<Filters>) => {
    setTab('findings')
    setF({ ...START, ...change })
  }
  const actions = (s: 'all' | ActionStatus) => {
    setTab('history')
    setStatus(s)
    setCategory('all')
  }
  const failing = Object.entries(health.data?.sources ?? {}).filter(([, s]) => !s.ok)
  return (
    <Page title="Action Center" intro="What needs a decision, what you can do about it and what was done. Nothing runs until you confirm it.">
      <State query={q}>
        {d && (
          <>
            <Card>
              <div className="grid grid-cols-[repeat(auto-fit,minmax(118px,1fr))] gap-2">
                <Number_ label="Open findings" value={d.counts.open} onClick={() => findings({})} />
                <Number_ label="Critical" value={d.counts.critical} tone="text-critical" onClick={() => findings({ severity: 'critical' })} />
                <Number_ label="Require attention" value={d.counts.highPriority} tone="text-serious" onClick={() => findings({ cls: 'requires_attention' })} />
                <Number_ label="With an action" value={d.counts.recommended} onClick={() => findings({ actionable: true })} />
                <Number_ label="Running now" value={d.counts.running} onClick={() => actions('running')} />
                <Number_ label="Completed, 7 days" value={d.counts.completed} onClick={() => actions('completed')} />
                <Number_ label="Failed, 7 days" value={d.counts.failed} tone="text-critical" onClick={() => actions('failed')} />
                <Number_ label="Uncertain result" value={d.counts.attention} tone="text-warning" onClick={() => actions('requires_attention')} />
              </div>
              <p className="mt-2 px-2 text-xs text-muted">
                {failing.length ? `Monitoring is incomplete: ${failing.map(([n]) => n).join(', ')} could not be read. ` : health.data ? 'Every monitoring source is working. ' : ''}
                <button type="button" className="text-accent hover:underline" onClick={() => go('settings', { section: 'sources' })}>
                  Data sources
                </button>
              </p>
            </Card>
            <Card>
              <Tabs
                label="Action Center views"
                value={tab}
                onChange={setTab}
                tabs={[
                  ['findings', 'Findings'],
                  ['history', 'Action history'],
                  ['rules', 'Maintenance rules'],
                  ['about', 'What Sentinel can do'],
                ]}
              />
              {tab === 'findings' && (
                <>
                  <div className="flex flex-wrap items-center gap-3 py-3">
                    <SearchBox label="Search finding or application" value={f.text} onChange={(text) => set({ text })} />
                    <Select
                      label="Status"
                      value={f.status}
                      onChange={(v) => set({ status: v })}
                      options={[
                        ['open', 'Open'],
                        ['acknowledged', 'Acknowledged'],
                        ['investigating', 'Investigating'],
                        ['dismissed', 'Dismissed'],
                        ['resolved', 'Resolved'],
                      ]}
                    />
                    <Select
                      label="Severity"
                      value={f.severity}
                      onChange={(severity) => set({ severity })}
                      options={[
                        ['all', 'All'],
                        ['low', 'Low and above'],
                        ['medium', 'Medium and above'],
                        ['high', 'High and above'],
                        ['critical', 'Critical'],
                      ]}
                    />
                    <Select label="Area" value={f.module} onChange={(module) => set({ module })} options={[['all', 'All'], ...(Object.entries(MODULE) as [Module, string][])]} />
                    <Select label="Priority" value={f.cls} onChange={(cls) => set({ cls })} options={[['all', 'All'], ...(Object.entries(CLASS) as [RecommendationClass, string][])]} />
                    <Select
                      label="Seen"
                      value={f.days}
                      onChange={(days) => set({ days })}
                      options={[
                        ['all', 'Any time'],
                        ['1', 'Last 24 hours'],
                        ['7', 'Last 7 days'],
                        ['30', 'Last 30 days'],
                      ]}
                    />
                    <Checkbox checked={f.actionable} onChange={(actionable) => set({ actionable })}>
                      Only with an action
                    </Checkbox>
                    {JSON.stringify(f) !== JSON.stringify(START) && (
                      <Button kind="quiet" onClick={() => setF(START)}>
                        Clear filters
                      </Button>
                    )}
                  </div>
                  <p role="status" className="text-xs text-muted">
                    {plural(shown.length, 'finding')} shown
                  </p>
                  {shown.length ? (
                    <ul>
                      {shown.map((x) => (
                        <FindingRow key={x.id} finding={x} suggestions={x.suggestions} />
                      ))}
                    </ul>
                  ) : (
                    <Empty>{d.findings.some((x) => x.status === 'open') ? 'No finding matches these filters.' : 'No open findings. Sentinel keeps watching in the background.'}</Empty>
                  )}
                </>
              )}
              {tab === 'history' && (
                <>
                  <div className="flex flex-wrap items-center gap-3 py-3">
                    <Select label="Status" value={status} onChange={setStatus} options={[['all', 'All'], ...(Object.entries(STATUS) as [ActionStatus, [string, string]][]).map(([k, v]) => [k, v[0]] as const)]} />
                    <Select label="Kind" value={category} onChange={setCategory} options={[['all', 'All'], ...Object.entries(CATEGORY)]} />
                  </div>
                  <ActionHistory actions={history} onOpen={(a) => setOpen(a.id)} empty={d.actions.length ? 'No action matches these filters.' : undefined} />
                </>
              )}
              {tab === 'rules' && <Rules />}
              {tab === 'about' && <Definitions />}
            </Card>
          </>
        )}
      </State>
      {selected && <RecordDialog a={selected} onClose={() => setOpen(undefined)} />}
    </Page>
  )
}
