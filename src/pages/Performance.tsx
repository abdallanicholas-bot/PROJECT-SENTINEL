import { useMemo, useState } from 'react'
import { TimeChart, type Series } from '../components/Chart'
import { EventList, FindingList } from '../components/Findings'
import { Table, type Column } from '../components/Table'
import { Card, Facts, Meter, Page, Select, State } from '../components/ui'
import { api } from '../lib/api'
import { bytes, duration, percent, rate, share } from '../lib/format'
import { useQuery } from '../lib/hooks'
import { useApp } from '../lib/settings'
import { SYSTEM, WINDOWS } from '../lib/platform'
import type { ProcessPoint, SystemSample } from '../lib/types'

type Range = 'live' | '1' | '6' | '24' | '168'
const RANGES = [
  ['live', 'Live'],
  ['1', 'Last hour'],
  ['6', 'Last 6 hours'],
  ['24', 'Last 24 hours'],
  ['168', 'Last 7 days'],
] as const

type S = Series<SystemSample>[]
const CPU: S = [{ label: 'CPU', value: (s) => s.cpu }]
const MEMORY: S = [
  { label: 'Memory in use', value: (s) => share(s.memUsed, s.memTotal) },
  { label: 'Commit charge', value: (s) => (s.commitUsed != null && s.commitLimit ? share(s.commitUsed, s.commitLimit) : null) },
]
const DISK: S = [{ label: 'Active time', value: (s) => s.diskActive }]
const DISK_RATE: S = [
  { label: 'Read', value: (s) => s.diskReadBps },
  { label: 'Write', value: (s) => s.diskWriteBps },
]
const NETWORK: S = [
  { label: 'Download', value: (s) => s.netRxBps },
  { label: 'Upload', value: (s) => s.netTxBps },
]
const GPU: S = [{ label: 'GPU', value: (s) => s.gpu }]

const EVENTS = ['cpu_spike', 'memory_pressure', 'disk_spike', 'process_restarted']

export interface Consumer {
  key: string
  name: string
  cpu: number
  mem: number
  peak: number
}

/** Adds up processes with the same name per moment, then averages over all moments. */
export function consumers(points: ProcessPoint[]): Consumer[] {
  const moments = new Set(points.map((p) => p.ts)).size
  const byName = new Map<string, Map<number, { cpu: number; mem: number }>>()
  for (const p of points) {
    const t = byName.get(p.name) ?? new Map()
    const v = t.get(p.ts) ?? { cpu: 0, mem: 0 }
    t.set(p.ts, { cpu: v.cpu + p.cpu, mem: v.mem + p.mem })
    byName.set(p.name, t)
  }
  return [...byName].map(([name, t]) => {
    const v = [...t.values()]
    const sum = (f: (x: { cpu: number; mem: number }) => number) => v.reduce((a, x) => a + f(x), 0)
    return { key: name, name, cpu: sum((x) => x.cpu) / moments, mem: sum((x) => x.mem) / v.length, peak: Math.max(...v.map((x) => x.cpu)) }
  })
}

const COLUMNS: Column<Consumer>[] = [
  { key: 'name', label: 'Program', value: (c) => c.name },
  { key: 'cpu', label: 'Average CPU', value: (c) => c.cpu, render: (c) => percent(c.cpu, 1), align: 'right' },
  { key: 'peak', label: 'Peak CPU', value: (c) => c.peak, render: (c) => percent(c.peak, 1), align: 'right' },
  { key: 'mem', label: 'Average memory', value: (c) => c.mem, render: (c) => bytes(c.mem), align: 'right' },
]

export function Performance() {
  const { settings } = useApp()
  const [range, setRange] = useState<Range>('live')
  const live = range === 'live'
  const hours = live ? 1 : Number(range)
  const from = () => Date.now() - hours * 3_600_000
  const samples = useQuery(`samples:${range}`, () => (live ? api.recentSamples() : api.samples(from(), Date.now())), live ? { on: ['sample'] } : { every: 30_000 })
  const points = useQuery(`points:${range}`, () => api.processPoints(from(), Date.now()), { every: 30_000 })
  const events = useQuery(`perf-events:${range}`, () => api.events({ from: from(), kinds: EVENTS, limit: 100 }), { on: ['events'] })
  const findings = useQuery('findings', api.findings, { on: ['findings'] })
  const specs = useQuery('specs', api.specs)
  const rows = samples.data ?? []
  const last = rows[rows.length - 1]
  const top = useMemo(() => consumers(points.data ?? []), [points.data])
  const t = settings.thresholds

  return (
    <Page title="Performance" intro="What the computer is doing now, what limited it, and which programs were responsible." actions={<Select label="Period" value={range} options={RANGES} onChange={setRange} />}>
      <Card title="Bottlenecks" note={`A finding appears when a resource stays above its limit for ${t.sustainedSeconds} seconds. Short peaks are normal.`}>
        <State query={findings}>
          <FindingList findings={(findings.data ?? []).filter((f) => f.module === 'performance' && f.status === 'open')} empty="Nothing is limiting this computer right now." link={false} />
        </State>
      </Card>
      <State query={samples}>
        <div className="grid gap-4 lg:grid-cols-2">
          <TimeChart title="CPU" rows={rows} series={CPU} format={percent} max={100} limit={{ value: t.cpuPct, label: 'Limit' }} />
          <TimeChart title="Memory" note="Commit charge is memory promised to programs. Programs fail when it reaches its limit." rows={rows} series={MEMORY} format={percent} max={100} limit={{ value: t.memPct, label: 'Limit' }} />
          <TimeChart title="Disk activity" note="Share of time the drives were busy." rows={rows} series={DISK} format={percent} max={100} limit={{ value: t.diskPct, label: 'Limit' }} empty={`${SYSTEM} does not provide this value on this computer.`} />
          <TimeChart title="Disk throughput" rows={rows} series={DISK_RATE} format={rate} />
          <TimeChart title="Network" rows={rows} series={NETWORK} format={rate} />
          <TimeChart title="GPU" note="The busiest graphics engine." rows={rows} series={GPU} format={percent} max={100} empty={`${SYSTEM} does not provide this value on this computer.`} />
        </div>
      </State>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Largest consumers" note="Averages for the selected period, from the most active programs. Live covers the last hour.">
          <State query={points}>
            <Table label="Largest consumers" columns={COLUMNS} rows={top} rowKey={(c) => c.key} sort={{ key: 'cpu', desc: true }} page={12} empty="The first values appear after about 30 seconds." />
          </State>
        </Card>
        <Card title="Processor cores" note="Current use of each logical core.">
          {last?.cores.length ? (
            <ul className="grid grid-cols-2 gap-x-6 gap-y-2.5 sm:grid-cols-4 lg:grid-cols-2 xl:grid-cols-4">
              {last.cores.map((c, i) => (
                <li key={i} className="text-xs">
                  <div className="mb-1 flex justify-between text-muted">
                    <span>Core {i}</span>
                    <span className="text-ink tabular-nums">{percent(c)}</span>
                  </div>
                  <Meter value={c} label={`Core ${i}`} />
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-[13px] text-muted">Waiting for the first measurement.</p>
          )}
          {specs.data && (
            <div className="mt-4 border-t border-line pt-3">
              <Facts
                items={[
                  ['Processor', specs.data.cpuModel],
                  ['Cores', `${specs.data.physicalCores} physical, ${specs.data.logicalCores} logical`],
                  ['Memory', bytes(specs.data.memTotal)],
                  [SYSTEM, `${specs.data.os} (${WINDOWS ? 'build' : 'kernel'} ${specs.data.osBuild})`],
                  last && ['Running for', duration(last.uptimeS)],
                ]}
              />
            </div>
          )}
        </Card>
      </div>
      <Card title="Timeline" note="CPU, memory and disk peaks, and programs that keep restarting.">
        <State query={events}>
          <EventList events={events.data ?? []} empty="No performance events in this period." />
        </State>
      </Card>
    </Page>
  )
}
