import { useMemo, useState } from 'react'
import { TimeChart, type Series } from '../components/Chart'
import { connectionColumns, FileFacts } from '../components/shared'
import { Table, type Column, type Compare } from '../components/Table'
import { Button, Card, Dialog, Facts, Page, SearchBox, Section, Select, State } from '../components/ui'
import { useActions } from '../lib/actions'
import { api } from '../lib/api'
import { bytes, dateTime, percent, plural, rate, since } from '../lib/format'
import { go, useQuery } from '../lib/hooks'
import { SYSTEM, WINDOWS } from '../lib/platform'
import type { ProcessInfo, ProcessPoint } from '../lib/types'

type Row = ProcessInfo & { depth: number }
type Filter = 'all' | 'active' | 'network' | 'services' | 'own'
type View = 'list' | 'tree' | 'apps'

export interface Group {
  key: string
  name: string
  publisher: string | null
  count: number
  cpu: number
  mem: number
  disk: number
  connections: number
}

/** One row per application with the sum of its processes. */
export function byApplication(rows: ProcessInfo[]): Group[] {
  const out = new Map<string, Group>()
  for (const p of rows) {
    const g = out.get(p.appKey) ?? { key: p.appKey, name: p.appName || p.name, publisher: p.publisher, count: 0, cpu: 0, mem: 0, disk: 0, connections: 0 }
    out.set(p.appKey, { ...g, count: g.count + 1, cpu: g.cpu + p.cpu, mem: g.mem + p.mem, disk: g.disk + p.diskReadBps + p.diskWriteBps, connections: g.connections + p.connections })
  }
  return [...out.values()]
}

const GROUPS: Column<Group>[] = [
  { key: 'name', label: 'Application', value: (g) => g.name },
  { key: 'count', label: 'Processes', value: (g) => g.count, align: 'right' },
  { key: 'cpu', label: 'CPU', value: (g) => g.cpu, render: (g) => percent(g.cpu, 1), align: 'right' },
  { key: 'mem', label: 'Memory', value: (g) => g.mem, render: (g) => bytes(g.mem), align: 'right' },
  { key: 'disk', label: 'I/O', value: (g) => g.disk, render: (g) => rate(g.disk), align: 'right' },
  { key: 'connections', label: 'Connections', value: (g) => g.connections, align: 'right', wide: true },
  { key: 'publisher', label: 'Publisher', value: (g) => g.publisher, render: (g) => g.publisher ?? <span className="text-muted">Unknown</span>, wide: true },
]

/** Orders processes so children follow their parent, each level sorted by `compare`. */
export function tree(rows: Row[], compare: Compare<Row>): Row[] {
  const ids = new Set(rows.map((r) => r.pid))
  const children = new Map<number | null, Row[]>()
  for (const r of rows) {
    const parent = r.ppid != null && r.ppid !== r.pid && ids.has(r.ppid) ? r.ppid : null
    children.set(parent, [...(children.get(parent) ?? []), r])
  }
  const out: Row[] = []
  const add = (parent: number | null, depth: number) => {
    for (const r of (children.get(parent) ?? []).sort(compare)) {
      out.push({ ...r, depth })
      add(r.pid, depth + 1)
    }
  }
  add(null, 0)
  return out
}

export function matches(p: ProcessInfo, text: string, filter: Filter): boolean {
  if (filter === 'active' && p.cpu < 0.1 && p.diskReadBps + p.diskWriteBps < 1024) return false
  if (filter === 'network' && !p.connections) return false
  if (filter === 'services' && !p.services.length) return false
  if (filter === 'own' && !p.own) return false
  const q = text.trim().toLowerCase()
  return !q || [p.name, p.appName, p.publisher, p.exe, String(p.pid), ...p.services].some((v) => v?.toLowerCase().includes(q))
}

const columns = (asTree: boolean): Column<Row>[] => [
  {
    key: 'name',
    label: 'Name',
    value: (p) => p.name,
    render: (p) => (
      <span style={{ paddingLeft: asTree ? p.depth * 16 : 0 }}>
        {p.name}
        {p.appName && p.appName !== p.name && <span className="ml-2 text-xs text-muted">{p.appName}</span>}
      </span>
    ),
  },
  { key: 'pid', label: 'PID', value: (p) => p.pid, align: 'right' },
  { key: 'cpu', label: 'CPU', value: (p) => p.cpu, render: (p) => percent(p.cpu, 1), align: 'right' },
  { key: 'mem', label: 'Memory', value: (p) => p.mem, render: (p) => bytes(p.mem), align: 'right' },
  { key: 'disk', label: 'I/O', value: (p) => p.diskReadBps + p.diskWriteBps, render: (p) => rate(p.diskReadBps + p.diskWriteBps), align: 'right' },
  { key: 'connections', label: 'Connections', value: (p) => p.connections, align: 'right', wide: true },
  { key: 'publisher', label: 'Publisher', value: (p) => p.publisher, render: (p) => p.publisher ?? <span className="text-muted">Unknown</span>, wide: true },
]

const HISTORY_CPU: Series<ProcessPoint>[] = [{ label: 'CPU', value: (p) => p.cpu }]
const HISTORY_MEM: Series<ProcessPoint>[] = [{ label: 'Memory', value: (p) => p.mem }]

function Detail({ pid, onClose, onOpen }: { pid: number; onClose: () => void; onOpen: (pid: number) => void }) {
  const q = useQuery(`process:${pid}`, () => api.processDetail(pid), { on: ['processes'] })
  const { start } = useActions()
  const d = q.data
  const p = d?.process
  const act = (action: 'process.close' | 'process.terminate') => p && start({ action, pid: p.pid, startTime: p.startTime })
  const link = (x: ProcessInfo) => (
    <button key={x.pid} type="button" onClick={() => onOpen(x.pid)} className="block text-accent hover:underline">
      {x.name} ({x.pid})
    </button>
  )
  return (
    <Dialog
      side
      title={p ? `${p.name} (PID ${pid})` : `Process ${pid}`}
      onClose={onClose}
      footer={
        p && (
          <>
            <Button kind="danger" onClick={() => act('process.terminate')}>
              Force to end
            </Button>
            <Button onClick={() => act('process.close')}>Ask to close</Button>
          </>
        )
      }
    >
      <State query={q}>
        {d && p && (
          <>
            <Section title="Activity">
              <Facts
                items={[
                  [
                    'Application',
                    <button key="a" type="button" className="text-accent hover:underline" onClick={() => go('security', { app: p.appKey })}>
                      {p.appName || p.name}
                    </button>,
                  ],
                  p.own && ['Part of', 'Sentinel itself'],
                  ['Publisher', p.publisher],
                  ['CPU', percent(p.cpu, 1)],
                  ['Memory', bytes(p.mem)],
                  ['Input and output', `Read ${rate(p.diskReadBps)}, write ${rate(p.diskWriteBps)}.${WINDOWS ? ' Windows counts files, network and devices together.' : ''}`],
                  ['Started', p.startTime ? `${dateTime(p.startTime * 1000)}, running for ${since(p.startTime)}` : null],
                  ['Services', d.services.length ? d.services.map((s) => `${s.displayName} (${s.state.toLowerCase()})`).join(', ') : 'None'],
                ]}
              />
            </Section>
            <Section title="Family">
              <Facts
                items={[
                  ['Started by', d.ancestors.length ? d.ancestors.map(link) : 'Its parent is no longer running or is not known.'],
                  ['Has started', d.children.length ? d.children.map(link) : 'No running child processes'],
                ]}
              />
            </Section>
            <Section title="File">{d.file ? <FileFacts file={d.file} /> : <p className="text-[13px] text-muted">{SYSTEM} does not reveal the location of this process to applications without administrator rights.</p>}</Section>
            <Section title="Connections">
              <Table label="Connections of this process" columns={connectionColumns} rows={d.connections} rowKey={(c) => `${c.protocol}${c.localAddr}${c.localPort}${c.remoteAddr}${c.remotePort}`} empty="No open connections." />
            </Section>
            <Section title="History" note="Recorded while this process was among the largest consumers.">
              <div className="space-y-3">
                <TimeChart title="CPU" rows={d.history} series={HISTORY_CPU} format={(n) => percent(n, 1)} height={110} empty="Nothing recorded for this process." />
                <TimeChart title="Memory" rows={d.history} series={HISTORY_MEM} format={bytes} height={110} empty="Nothing recorded for this process." />
              </div>
            </Section>
          </>
        )}
      </State>
    </Dialog>
  )
}

export function Processes({ params }: { params: URLSearchParams }) {
  const q = useQuery('processes', api.processes, { on: ['processes'] })
  const [text, setText] = useState('')
  const [filter, setFilter] = useState<Filter>('all')
  const [view, setView] = useState<View>('list')
  const asTree = view === 'tree'
  const rows = useMemo(() => (q.data ?? []).filter((p) => matches(p, text, filter)).map((p) => ({ ...p, depth: 0 })), [q.data, text, filter])
  const groups = useMemo(() => (view === 'apps' ? byApplication(rows) : []), [rows, view])
  const cols = useMemo(() => columns(asTree), [asTree])
  const pid = Number(params.get('pid')) || undefined
  return (
    <Page title="Processes" intro={q.data && `${plural(rows.length, 'process', 'processes')} shown of ${q.data.length}. Select one to see its file, family, connections and history.`}>
      <Card>
        <div className="mb-3 flex flex-wrap items-center gap-3">
          <SearchBox label="Search name, publisher, path or PID" value={text} onChange={setText} />
          <Select
            label="Show"
            value={filter}
            onChange={setFilter}
            options={[
              ['all', 'All processes'],
              ['active', 'Active now'],
              ['network', 'With connections'],
              ['services', 'Services'],
              ['own', 'Sentinel itself'],
            ]}
          />
          <Select
            label="View"
            value={view}
            onChange={setView}
            options={[
              ['list', 'List'],
              ['tree', 'Tree'],
              ['apps', 'By application'],
            ]}
          />
          {(text || filter !== 'all') && (
            <Button
              kind="quiet"
              onClick={() => {
                setText('')
                setFilter('all')
              }}
            >
              Clear filters
            </Button>
          )}
        </div>
        <State query={q}>
          {view === 'apps' ? (
            <Table
              label="Processes by application"
              columns={GROUPS}
              rows={groups}
              rowKey={(g) => g.key}
              sort={{ key: 'mem', desc: true }}
              onOpen={(g) => go('security', { app: g.key })}
              openLabel={(g) => g.name}
              empty="No process matches these filters."
            />
          ) : (
            <Table
              label="Processes"
              columns={cols}
              rows={rows}
              rowKey={(p) => `${p.pid}:${p.startTime}`}
              sort={{ key: 'cpu', desc: true }}
              arrange={asTree ? tree : undefined}
              onOpen={(p) => go('processes', { pid: String(p.pid) })}
              openLabel={(p) => `${p.name}, PID ${p.pid}`}
              empty="No process matches these filters."
            />
          )}
        </State>
      </Card>
      {pid != null && <Detail pid={pid} onClose={() => go('processes')} onOpen={(p) => go('processes', { pid: String(p) })} />}
    </Page>
  )
}
