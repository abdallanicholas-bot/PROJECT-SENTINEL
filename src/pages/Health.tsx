import { useMemo, useState } from 'react'
import { TimeChart, type Series } from '../components/Chart'
import { SystemSettings } from '../components/shared'
import { Table, type Column } from '../components/Table'
import { Button, Card, Empty, Facts, Notice, Page, Select, State, Tabs, Tag } from '../components/ui'
import { api } from '../lib/api'
import { ago, bytes, dateTime, duration, percent, plural } from '../lib/format'
import { useAction, useQuery } from '../lib/hooks'
import { SYSTEM, WINDOWS } from '../lib/platform'
import type { HealthCategory, HealthDay, LogEvent, SystemHealth } from '../lib/types'

const CATEGORY: Record<string, string> = { app_crash: 'Program crashes', app_hang: 'Programs that stopped responding', shutdown: 'Unexpected shutdowns', blue_screen: WINDOWS ? 'Blue screens' : 'System crashes', ...(WINDOWS ? {} : { memory: 'Memory was full' }), service: 'Services', hardware: 'Hardware errors', driver: 'Drivers', drive: 'Drives', update: 'System updates' }
const DRIVE = { healthy: ['good', 'Healthy'], warning: ['warning', 'Warning'], critical: ['critical', 'Critical'], unknown: ['plain', 'Unknown'], unsupported: ['plain', 'Not supported'] } as const
const PROTECT = { on: ['good', 'On'], off: ['critical', 'Off'], attention: ['warning', 'Needs attention'], unknown: ['plain', 'Unknown'] } as const

const EVENTS: Column<LogEvent>[] = [
  { key: 'when', label: 'When', value: (e) => e.ts, render: (e) => dateTime(e.ts) },
  { key: 'title', label: 'What happened', long: true, value: (e) => e.title },
  { key: 'detail', label: 'Details', long: true, value: (e) => e.detail, wide: true },
  { key: 'id', label: 'Event', value: (e) => `${e.source} ${e.eventId}`, wide: true },
]

type Day = HealthDay & { ts: number }
const SCORE: Series<Day>[] = [{ label: 'Health', value: (d) => d.score }]

function CategoryRow({ c }: { c: HealthCategory }) {
  return (
    <li className="flex gap-4 border-b border-line/60 py-3 text-[13px] last:border-0">
      <span className="w-14 shrink-0 text-xl leading-6 font-semibold tabular-nums">{c.score ?? '–'}</span>
      <div className="min-w-0 flex-1">
        <p>
          <span className="font-medium">{c.name}</span> <span className="text-xs text-muted">counts {c.weight}%</span>
        </p>
        {c.reasons.length > 0 && (
          <ul className="mt-1 space-y-0.5">
            {c.reasons.map(([why, points]) => (
              <li key={why} className="flex gap-3">
                <span className="w-8 shrink-0 text-right text-muted tabular-nums">−{points}</span>
                <span className="min-w-0 break-words">{why}</span>
              </li>
            ))}
          </ul>
        )}
        {c.score !== null && !c.reasons.length && <p className="text-muted">Nothing takes points away.</p>}
        {c.note && <p className="mt-1 text-xs text-muted">{c.note}</p>}
      </div>
    </li>
  )
}

export function compareDays(history: HealthDay[]): string | undefined {
  const [first, last] = [history[0], history[history.length - 1]]
  if (history.length < 2 || first.score == null || last.score == null) return undefined
  const d = last.score - first.score
  return d === 0 ? `The same as on ${first.day}.` : `${Math.abs(d)} ${Math.abs(d) === 1 ? 'point' : 'points'} ${d > 0 ? 'higher' : 'lower'} than on ${first.day}.`
}

function Hardware({ d }: { d: SystemHealth }) {
  const h = d.hardware
  if (!h) return <Empty>The hardware has not been read yet.</Empty>
  return (
    <div className="grid gap-x-8 gap-y-5 pt-4 lg:grid-cols-2">
      <section>
        <h3 className="mb-2 text-[13px] font-semibold">Computer</h3>
        <Facts
          items={[
            ['Model', [h.manufacturer, h.model].filter(Boolean).join(' ') || null],
            ['Processor', d.specs.cpuModel],
            ['Cores', `${d.specs.physicalCores} physical, ${d.specs.logicalCores} logical`],
            ['Memory', bytes(d.specs.memTotal)],
            ...h.graphics.map(([name, driver]) => ['Graphics', `${name}, driver ${driver || 'unknown'}`] as const),
            ['Battery', h.battery ? `${h.battery.percent == null ? 'Charge unknown' : `${h.battery.percent}% charged`}${h.battery.pluggedIn ? ', plugged in' : ''}${h.battery.capacityPct == null ? '' : `. Holds ${percent(h.battery.capacityPct)} of its original capacity`}` : 'This computer has none'],
          ]}
        />
      </section>
      <section>
        <h3 className="mb-2 text-[13px] font-semibold">{SYSTEM}</h3>
        <Facts
          items={[
            ['Edition', d.specs.os],
            ['Version', h.release],
            [WINDOWS ? 'Build' : 'Kernel', d.specs.osBuild],
            ['Architecture', d.specs.arch],
            ['Running for', d.uptime ? duration(d.uptime) : null],
            ['Last installed update', h.lastUpdate ? `${h.lastUpdate[0]} on ${h.lastUpdate[1]}` : null],
          ]}
        />
      </section>
      <section>
        <h3 className="mb-2 text-[13px] font-semibold">Drives</h3>
        <ul className="space-y-2 text-[13px]">
          {h.drives.map((x, i) => (
            <li key={i} className="flex flex-wrap items-center justify-between gap-2">
              <span className="min-w-0 break-words">
                {x.name}{' '}
                <span className="text-xs text-muted">
                  {x.media}, {x.bus}, {bytes(x.size)}
                </span>
              </span>
              <Tag tone={DRIVE[x.health][0]}>{DRIVE[x.health][1]}</Tag>
            </li>
          ))}
        </ul>
        <p className="mt-2 text-xs text-muted">This is the state that {SYSTEM} reports for each drive. Drives can fail without a warning, so keep a backup.</p>
      </section>
      <section>
        <h3 className="mb-2 text-[13px] font-semibold">Protection</h3>
        <ul className="space-y-2 text-[13px]">
          {[...h.security, ...(d.firewall ?? []).map(([n, on]) => ({ name: `Firewall, ${n.toLowerCase()}`, state: on ? ('on' as const) : ('off' as const), detail: '' }))].map((p) => (
            <li key={p.name} className="flex items-start justify-between gap-3">
              <span className="min-w-0">
                {p.name}
                {p.detail && <span className="block text-xs text-muted">{p.detail}</span>}
              </span>
              <Tag tone={PROTECT[p.state][0]}>{PROTECT[p.state][1]}</Tag>
            </li>
          ))}
        </ul>
      </section>
      {h.missing.length > 0 && (
        <div className="lg:col-span-2">
          <Notice>Not available: {h.missing.join(' ')}</Notice>
        </div>
      )}
    </div>
  )
}

export function Health() {
  const q = useQuery('system-health', api.systemHealth, { on: ['health', 'findings'] })
  const { busy, error, run } = useAction()
  const [tab, setTab] = useState<'score' | 'computer' | 'log'>('score')
  const [cat, setCat] = useState('all')
  const d = q.data
  const days = useMemo(() => (d?.history ?? []).map((x) => ({ ...x, ts: new Date(`${x.day}T12:00:00`).getTime() })), [d])
  const log = d?.log?.filter((e) => cat === 'all' || e.category === cat) ?? []
  const change = compareDays(d?.history ?? [])
  const refresh = () =>
    run('refresh', async () => {
      await api.refreshHealth()
      await q.reload()
    })
  return (
    <Page
      title="System Health"
      intro={d && (d.current.score == null ? 'There is not enough data for a score yet.' : `Health ${d.current.score} of 100. ${change ?? ''}`)}
      actions={
        <>
          <SystemSettings page="update">Windows Update</SystemSettings>
          <Button busy={!!busy} onClick={refresh}>
            Read again
          </Button>
        </>
      }
    >
      {error && <Notice tone="error">{error}</Notice>}
      <State query={q}>
        {d && (
          <Card>
            <Tabs
              label="System Health views"
              value={tab}
              onChange={setTab}
              tabs={[
                ['score', 'Score'],
                ['computer', `Hardware and ${SYSTEM}`],
                ['log', `Reliability${d.log ? ` (${d.log.length})` : ''}`],
              ]}
            />
            {tab === 'score' && (
              <>
                <ul>
                  {d.current.categories.map((c) => (
                    <CategoryRow key={c.name} c={c} />
                  ))}
                </ul>
                <p className="py-3 text-xs text-muted">Each part starts at 100 and loses the points listed next to it. A part without data has no score and is left out of the total. One problem that costs 25 points or more limits the total to 84, one that costs 40 or more limits it to 59, so an average cannot hide it.{d.current.limitedBy && ` Now limited by: ${d.current.limitedBy}.`} The score describes what Sentinel can see and is no guarantee.</p>
                <TimeChart title="Score per day" note="One value is kept for each day that Sentinel ran." rows={days} series={SCORE} format={(n) => String(Math.round(n))} max={100} height={150} empty="The first day is not recorded yet." />
              </>
            )}
            {tab === 'computer' && <Hardware d={d} />}
            {tab === 'log' && (
              <>
                <div className="flex flex-wrap items-center gap-3 py-3">
                  <Select label="Show" value={cat} onChange={setCat} options={[['all', 'Everything'], ...Object.entries(CATEGORY)]} />
                  <span className="text-xs text-muted">
                    {plural(log.length, 'event')} in the last {d.logDays} days
                  </span>
                </div>
                {d.log ? <Table label="Reliability events" columns={EVENTS} rows={log} rowKey={(e) => `${e.ts}${e.eventId}${e.title}${d.log!.indexOf(e)}`} sort={{ key: 'when', desc: true }} empty={`${SYSTEM} recorded nothing of this kind.`} page={50} /> : <Empty>The records of {SYSTEM} could not be read.</Empty>}
                <p className="mt-3 text-xs text-muted">From {WINDOWS ? 'the System and Application logs of Windows' : SYSTEM === 'macOS' ? 'the crash reports and records of macOS' : 'the system journal'}, at most 400 entries of each kind. A single event is usually harmless. Many of the same kind are worth a look.</p>
              </>
            )}
            {d.hardware && tab === 'computer' && <p className="mt-4 text-xs text-muted">Hardware read {ago(d.hardware.readAt).toLowerCase()}.</p>}
          </Card>
        )}
      </State>
    </Page>
  )
}
