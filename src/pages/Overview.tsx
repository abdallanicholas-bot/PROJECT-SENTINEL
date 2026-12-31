import { ArrowDown, ArrowUp, SlidersHorizontal } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { TimeChart } from '../components/Chart'
import { EventList, FindingList } from '../components/Findings'
import { Button, Card, Checkbox, Dialog, Meter, Notice, Page, State } from '../components/ui'
import { api } from '../lib/api'
import { ago, bytes, count, percent, plural, rate, share } from '../lib/format'
import { go, useAction, useQuery } from '../lib/hooks'
import { useApp } from '../lib/settings'
import type { Overview as Data, OverviewCard, SystemSample } from '../lib/types'

const CARDS: Record<OverviewCard, string> = { resources: 'Current resources', charts: 'CPU and memory charts', recommendations: 'Recommendations', security: 'Security and software', storage: 'Storage', events: 'Recent events' }

const CPU = [{ label: 'CPU', value: (s: SystemSample) => s.cpu }]
const MEMORY = [{ label: 'Memory', value: (s: SystemSample) => share(s.memUsed, s.memTotal) }]

export function healthText(d: Pick<Data, 'health' | 'openFindings'>): string {
  if (d.health == null) return 'Still collecting the first data'
  if (d.health >= 85) return d.openFindings ? 'In good shape, with some suggestions' : 'In good shape'
  if (d.health >= 60) return 'Some things are worth a look'
  return 'Needs your attention'
}

function Resource({ label, value, detail, pct, limit }: { label: string; value: string; detail: string; pct: number | null; limit?: number }) {
  return (
    <div className="min-w-0">
      <div className="text-xs text-muted">{label}</div>
      <div className="mt-0.5 mb-1.5 text-lg font-semibold">{value}</div>
      {pct != null && <Meter value={pct} label={label} limit={limit} />}
      <div className="mt-1.5 truncate text-xs text-muted" title={detail}>
        {detail}
      </div>
    </div>
  )
}

const Line = ({ label, value, onClick }: { label: string; value: ReactNode; onClick: () => void }) => (
  <li>
    <button type="button" onClick={onClick} className="flex w-full items-center justify-between gap-3 rounded px-1 py-1.5 text-left text-[13px] hover:bg-raised">
      <span className="text-muted">{label}</span>
      <span className="text-right font-medium">{value}</span>
    </button>
  </li>
)

function Customize({ onClose }: { onClose: () => void }) {
  const { settings, save } = useApp()
  const { error, run } = useAction()
  const cards = settings.overviewCards
  const all = [...cards, ...(Object.keys(CARDS) as OverviewCard[]).filter((c) => !cards.includes(c))]
  const set = (next: OverviewCard[]) => void run('save', () => save({ overviewCards: next }))
  const move = (i: number, d: number) => {
    const next = [...cards]
    ;[next[i], next[i + d]] = [next[i + d], next[i]]
    set(next)
  }
  return (
    <Dialog title="Customize Overview" onClose={onClose} footer={<Button onClick={onClose}>Done</Button>}>
      {error && <Notice tone="error">{error}</Notice>}
      <ul className="space-y-1">
        {all.map((c) => {
          const i = cards.indexOf(c)
          return (
            <li key={c} className="flex items-center justify-between py-1">
              <Checkbox checked={i >= 0} onChange={(on) => set(on ? [...cards, c] : cards.filter((x) => x !== c))}>
                {CARDS[c]}
              </Checkbox>
              <span className="flex gap-1">
                <Button kind="quiet" aria-label={`Move ${CARDS[c]} up`} icon={ArrowUp} disabled={i <= 0} onClick={() => move(i, -1)} />
                <Button kind="quiet" aria-label={`Move ${CARDS[c]} down`} icon={ArrowDown} disabled={i < 0 || i === cards.length - 1} onClick={() => move(i, 1)} />
              </span>
            </li>
          )
        })}
      </ul>
    </Dialog>
  )
}

export function Overview() {
  const { settings } = useApp()
  const [custom, setCustom] = useState(false)
  const q = useQuery('overview', api.overview, { every: 5000, on: ['findings', 'inventory'] })
  const samples = useQuery('live', api.recentSamples, { every: 5000, enabled: settings.overviewCards.includes('charts') })
  const d = q.data
  const t = settings.thresholds

  const card = (c: OverviewCard, d: Data): ReactNode => {
    const s = d.sample
    switch (c) {
      case 'resources':
        return (
          <Card key={c} className="lg:col-span-2">
            <div className="grid grid-cols-[repeat(auto-fit,minmax(150px,1fr))] gap-5">
              <Resource label="CPU" value={percent(s.cpu)} pct={s.cpu} limit={t.cpuPct} detail={plural(d.processCount, 'process', 'processes')} />
              <Resource label="Memory" value={percent(share(s.memUsed, s.memTotal))} pct={share(s.memUsed, s.memTotal)} limit={t.memPct} detail={`${bytes(s.memUsed)} of ${bytes(s.memTotal)}`} />
              <Resource label="Disk activity" value={percent(s.diskActive)} pct={s.diskActive} limit={t.diskPct} detail={`Read ${rate(s.diskReadBps)}, write ${rate(s.diskWriteBps)}`} />
              <Resource label="Network" value={rate(s.netRxBps + s.netTxBps)} pct={null} detail={`Down ${rate(s.netRxBps)}, up ${rate(s.netTxBps)}`} />
              {s.gpu != null && <Resource label="GPU" value={percent(s.gpu)} pct={s.gpu} detail="Busiest engine" />}
            </div>
          </Card>
        )
      case 'charts':
        return (
          <div key={c} className="grid gap-4 lg:col-span-2 lg:grid-cols-2">
            <TimeChart title="CPU" rows={samples.data ?? []} series={CPU} format={percent} max={100} height={140} empty="Collecting the first measurements." />
            <TimeChart title="Memory" rows={samples.data ?? []} series={MEMORY} format={percent} max={100} height={140} empty="Collecting the first measurements." />
          </div>
        )
      case 'recommendations':
        return (
          <Card key={c} title="Recommendations" note="Ordered by importance. Nothing runs until you confirm it." className="lg:col-span-2" actions={d.openFindings > 0 && <Button onClick={() => go('actions')}>Open Action Center ({count(d.openFindings)})</Button>}>
            <FindingList findings={d.recommendations} empty="No open findings. Sentinel keeps watching in the background." />
          </Card>
        )
      case 'security':
        return (
          <Card key={c} title="Security and software">
            <ul>
              <Line label="Critical and high findings" value={count(d.security.critical + d.security.high)} onClick={() => go('actions')} />
              <Line label="Medium and low findings" value={count(d.security.medium + d.security.low)} onClick={() => go('actions')} />
              <Line label="Uncertain findings" value={count(d.security.unverified)} onClick={() => go('actions')} />
              <Line label="Applications installed" value={count(d.appCount)} onClick={() => go('security')} />
              <Line label="Updates available" value={d.updatesChecked ? count(d.outdated) : 'Not checked'} onClick={() => go('software')} />
              <Line label="Vulnerability data" value={d.vulnUpdated ? `Updated ${ago(d.vulnUpdated).toLowerCase()}` : 'Not downloaded'} onClick={() => go('vulnerabilities')} />
              <Line label="Internet connections" value={count(d.connectionCount)} onClick={() => go('network')} />
            </ul>
          </Card>
        )
      case 'storage':
        return (
          <Card key={c} title="Storage" actions={<Button onClick={() => go('storage')}>Open</Button>}>
            <ul className="space-y-3">
              {d.volumes.map((v) => (
                <li key={v.mount} className="text-[13px]">
                  <div className="mb-1 flex justify-between gap-3">
                    <span>
                      {v.mount.replace('\\', '')} {v.label}
                    </span>
                    <span className="text-muted">
                      {bytes(v.free)} free of {bytes(v.total)}
                    </span>
                  </div>
                  <Meter value={share(v.total - v.free, v.total)} label={`Drive ${v.mount} used`} limit={100 - t.storageFreePct} />
                </li>
              ))}
            </ul>
            <p className="mt-3 text-xs text-muted">{d.cleanup ? `${bytes(d.cleanup.size)} could be cleaned up, checked ${ago(d.cleanup.ts).toLowerCase()}.` : 'Cleanup suggestions have not been checked yet.'}</p>
          </Card>
        )
      case 'events':
        return (
          <Card key={c} title="Recent events" className="lg:col-span-2">
            <EventList events={d.events} />
          </Card>
        )
    }
  }

  return (
    <Page
      title="Overview"
      intro={d && `${healthText(d)}. ${d.health == null ? '' : `Health ${d.health} of 100. `}${d.investigations ? `${plural(d.investigations, 'open investigation')}.` : ''}`}
      actions={
        <>
          <Button onClick={() => go('health')}>How the score is made</Button>
          <Button icon={SlidersHorizontal} onClick={() => setCustom(true)}>
            Customize
          </Button>
        </>
      }
    >
      <State query={q}>{d && <div className="grid gap-4 lg:grid-cols-2">{settings.overviewCards.length ? settings.overviewCards.map((c) => card(c, d)) : <Notice>All cards are hidden. Use Customize to show some.</Notice>}</div>}</State>
      {custom && <Customize onClose={() => setCustom(false)} />}
    </Page>
  )
}
