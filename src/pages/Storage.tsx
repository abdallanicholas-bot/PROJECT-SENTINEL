import { ChevronRight, FolderSearch } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Reveal, SystemSettings } from '../components/shared'
import { Table, type Column } from '../components/Table'
import { Button, Card, Checkbox, Dialog, Empty, Facts, Meter, Notice, Page, Section, Select, State, Tabs, Tag } from '../components/ui'
import { api } from '../lib/api'
import { ago, bytes, count, date, dateTime, plural, share, words } from '../lib/format'
import { useAction, useQuery, type Query } from '../lib/hooks'
import { useApp } from '../lib/settings'
import { WINDOWS } from '../lib/platform'
import type { Candidate, CleanupResult, DirNode, FileItem, Plan, Quarantine, ScanResult, ScanStatus, VolumeDetail } from '../lib/types'

export function forecastText(v: VolumeDetail): string {
  const f = v.forecast
  if (!f) return 'Not enough history for a forecast yet. Sentinel needs a few days of measurements.'
  if (f.daysUntilFull == null) return `Use is stable or falling (${f.basis}).`
  return `Grows by about ${bytes(f.bytesPerDay)} a day and would be full in about ${plural(Math.round(f.daysUntilFull), 'day')} (${f.basis}${f.reliable ? '' : ', low reliability'}).`
}

/** Finds a folder in the scanned tree together with the way to it. */
export function trail(root: DirNode, path: string): DirNode[] {
  if (root.path === path) return [root]
  for (const c of root.children) {
    if (path === c.path || path.startsWith(c.path.endsWith('\\') ? c.path : `${c.path}\\`)) {
      const t = trail(c, path)
      if (t.length) return [root, ...t]
    }
  }
  return []
}

function Folders({ tree }: { tree: DirNode }) {
  const [path, setPath] = useState(tree.path)
  const way = trail(tree, path)
  const node = way[way.length - 1] ?? tree
  const rows = [...node.children].sort((a, b) => b.size - a.size)
  const max = Math.max(node.other, rows[0]?.size ?? 0, 1)
  const bar = (size: number) => (
    <span className="h-2 rounded-r bg-(--series-1)" style={{ width: `${Math.max(0.5, (size / max) * 100)}%` }} aria-hidden />
  )
  const grid = 'grid w-full grid-cols-[minmax(8rem,16rem)_1fr_5rem_3rem] items-center gap-3 px-1 py-1.5 text-left text-[13px]'
  return (
    <>
      <nav aria-label="Folder path" className="mb-2 flex flex-wrap items-center gap-1 text-[13px]">
        {way.map((n, i) => (
          <span key={n.path} className="inline-flex items-center gap-1">
            {i > 0 && <ChevronRight size={13} className="text-muted" aria-hidden />}
            {i < way.length - 1 ? (
              <button type="button" className="text-accent hover:underline" onClick={() => setPath(n.path)}>
                {n.name}
              </button>
            ) : (
              <span aria-current="location" className="font-medium">
                {n.name}
              </span>
            )}
          </span>
        ))}
        <span className="ml-2 text-xs text-muted">
          {bytes(node.size)} in {plural(node.files, 'file')}
        </span>
      </nav>
      <ul aria-label="Folders by size">
        {rows.map((c) => (
          <li key={c.path}>
            <button type="button" disabled={!c.children.length} onClick={() => setPath(c.path)} className={`${grid} rounded enabled:hover:bg-raised`} title={c.path}>
              <span className={`truncate ${c.children.length ? 'text-accent' : ''}`}>{c.name}</span>
              {bar(c.size)}
              <span className="text-right tabular-nums">{bytes(c.size)}</span>
              <span className="text-right text-xs text-muted tabular-nums">{Math.round(share(c.size, node.size))}%</span>
            </button>
          </li>
        ))}
        {node.other > 0 && (
          <li className={`${grid} text-muted`}>
            <span>Files and small folders</span>
            {bar(node.other)}
            <span className="text-right tabular-nums">{bytes(node.other)}</span>
            <span className="text-right text-xs tabular-nums">{Math.round(share(node.other, node.size))}%</span>
          </li>
        )}
      </ul>
      <div className="mt-3">
        <Reveal path={node.path} label={WINDOWS ? 'Open in Explorer' : 'Show in folder'} />
      </div>
    </>
  )
}

const FILES: Column<FileItem>[] = [
  { key: 'path', long: true, label: 'File', value: (f) => f.path, render: (f) => <span title={f.path}>{f.path}</span> },
  { key: 'kind', label: 'Kind', value: (f) => f.kind },
  { key: 'modified', label: 'Changed', value: (f) => f.modified, render: (f) => date(f.modified), wide: true },
  { key: 'size', label: 'Size', value: (f) => f.size, render: (f) => bytes(f.size), align: 'right' },
  { key: 'show', label: 'Location', render: (f) => <Reveal path={f.path} label="Show" /> },
]

function Scan({ volumes, status, result }: { volumes: VolumeDetail[]; status: Query<ScanStatus>; result: Query<ScanResult | null> }) {
  const { info } = useApp()
  const places = [...(info.profileDir ? [[info.profileDir, 'Your user folder'] as const] : []), ...volumes.map((v) => [v.volume.mount, `Drive ${v.volume.mount.replace('\\', '')} ${v.volume.label}`] as const)]
  const [root, setRoot] = useState(info.profileDir ?? volumes[0]?.volume.mount ?? 'C:\\')
  const [dups, setDups] = useState(false)
  const { busy, error, run } = useAction()
  const s = status.data
  const r = result.data
  const start = () =>
    run('scan', async () => {
      await api.startScan(root, dups)
      await status.reload()
    })
  return (
    <div className="space-y-4">
      <Card title="Find what uses the space" note="A scan only reads names, sizes and dates. Duplicate search also reads the contents of large files with equal sizes. Links to other places are not followed.">
        <div className="flex flex-wrap items-center gap-3">
          <Select label="Scan" value={root} options={places} onChange={setRoot} />
          <Checkbox checked={dups} onChange={setDups}>
            Look for duplicate files (slower)
          </Checkbox>
          {s?.running ? (
            <Button onClick={() => void api.cancelScan()}>Cancel scan</Button>
          ) : (
            <Button kind="primary" icon={FolderSearch} busy={!!busy} onClick={start}>
              Start scan
            </Button>
          )}
        </div>
        <div className="mt-3 space-y-2">
          {s?.running && (
            <Notice>
              Scanning {s.root}: {count(s.files)} files, {bytes(s.bytes)} so far.
            </Notice>
          )}
          {error && <Notice tone="error">{error}</Notice>}
        </div>
      </Card>
      <State query={result}>
        {!r ? (
          <Card>
            <Empty>No scan has been run since Sentinel started.</Empty>
          </Card>
        ) : (
          <>
            <Card title="Largest folders" note={`${r.root}, scanned ${ago(r.finished).toLowerCase()}.${r.unreadable ? ` ${plural(r.unreadable, 'folder')} could not be read, so totals may be too low.` : ''}`}>
              <Folders key={r.finished} tree={r.tree} />
            </Card>
            <div className="grid gap-4 lg:grid-cols-2">
              <Card title="Kinds of files">
                <Table
                  label="Kinds of files"
                  columns={[
                    { key: 'kind', label: 'Kind', value: (k) => k[0] },
                    { key: 'files', label: 'Files', value: (k) => k[2], render: (k) => count(k[2]), align: 'right' },
                    { key: 'size', label: 'Size', value: (k) => k[1], render: (k) => bytes(k[1]), align: 'right' },
                  ]}
                  rows={r.kinds}
                  rowKey={(k) => k[0]}
                  sort={{ key: 'size', desc: true }}
                  empty="No files."
                />
              </Card>
              <Card title="Growing folders" note="Compared with the previous scan of the same place.">
                <Table
                  label="Growing folders"
                  columns={[
                    { key: 'path', long: true, label: 'Folder', value: (g) => g.path },
                    { key: 'grown', label: 'Growth', value: (g) => g.to - g.from, render: (g) => `+${bytes(g.to - g.from)}`, align: 'right' },
                  ]}
                  rows={r.growth}
                  rowKey={(g) => g.path}
                  sort={{ key: 'grown', desc: true }}
                  page={10}
                  empty="No folder has grown, or there is no earlier scan to compare with."
                />
              </Card>
            </div>
            <Card title="Large files" note="Shown for information. Size alone says nothing about whether a file is needed, so Sentinel never removes these.">
              <Table label="Large files" columns={FILES} rows={r.largeFiles} rowKey={(f) => f.path} sort={{ key: 'size', desc: true }} page={15} empty="No large files were found." />
            </Card>
            <Card title="Possible leftovers" note="Data folders that match no installed application. This is a guess: check before you remove anything yourself.">
              <Table
                label="Possible leftovers"
                columns={[
                  { key: 'path', long: true, label: 'Folder', value: (l) => l.path, render: (l) => <span title={l.reason}>{l.path}</span> },
                  { key: 'changed', label: 'Last change', value: (l) => l.lastChanged, render: (l) => date(l.lastChanged) },
                  { key: 'size', label: 'Size', value: (l) => l.size, render: (l) => bytes(l.size), align: 'right' },
                  { key: 'show', label: 'Location', render: (l) => <Reveal path={l.path} label="Show" /> },
                ]}
                rows={r.leftovers}
                rowKey={(l) => l.path}
                sort={{ key: 'size', desc: true }}
                page={10}
                empty="None found in the scanned place."
              />
            </Card>
            <Card title="Old logs" note="Log files that have not changed for a long time.">
              <Table label="Old logs" columns={FILES} rows={r.oldLogs} rowKey={(f) => f.path} sort={{ key: 'size', desc: true }} page={10} empty="No old logs were found." />
            </Card>
            {r.duplicates.length > 0 && (
              <Card title="Duplicate files" note="These files have identical contents. Sentinel does not choose which copy to keep.">
                <ul className="space-y-3 text-[13px]">
                  {r.duplicates.map((d) => (
                    <li key={d.paths[0]}>
                      <div className="font-medium">
                        {plural(d.paths.length, 'copy', 'copies')} of {bytes(d.size)}, {bytes(d.wasted)} more than one copy needs
                      </div>
                      {d.paths.map((p) => (
                        <div key={p} className="truncate text-xs text-muted" title={p}>
                          {p}
                        </div>
                      ))}
                    </li>
                  ))}
                </ul>
              </Card>
            )}
          </>
        )}
      </State>
    </div>
  )
}

function Confirm({ plan, onClose, onDone }: { plan: Plan; onClose: () => void; onDone: (r: CleanupResult) => void }) {
  const [sure, setSure] = useState(false)
  const [permanent, setPermanent] = useState(false)
  const { busy, error, run } = useAction()
  const forGood = plan.permanentReason
  const go = async () => {
    const r = await run('clean', () => api.cleanupExecute({ planId: plan.id, confirmed: true, fileCount: plan.fileCount, totalSize: plan.totalSize, allowPermanent: permanent }))
    if (r) onDone(r)
  }
  return (
    <Dialog
      title={forGood ? 'Review permanent deletion' : 'Review cleanup'}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button kind={forGood ? 'danger' : 'primary'} busy={!!busy} disabled={!sure || !plan.fileCount || (!!forGood && !permanent)} onClick={go}>
            {forGood ? `Delete ${plural(plan.fileCount, 'file')} permanently` : `Move ${plural(plan.fileCount, 'file')} to quarantine`}
          </Button>
        </>
      }
    >
      <Section title={`${plural(plan.fileCount, 'file')}, ${bytes(plan.totalSize)}`}>
        {forGood ? <Notice tone="warning">{forGood}</Notice> : <p className="text-[13px] text-muted">Files move to Sentinel's quarantine, where you can restore them. The space becomes free when you empty the quarantine.</p>}
      </Section>
      <Section title="What happens">
        <ul className="space-y-2 text-[13px]">
          {plan.rules.map((r) => (
            <li key={r.id}>
              <span className="font-medium">{r.title}</span> <span className="text-muted">{r.consequence}</span>
            </li>
          ))}
        </ul>
      </Section>
      <Section title="Files" note={plan.items.length > 500 ? `The 500 largest of ${count(plan.items.length)} are listed.` : undefined}>
        <ul aria-label="Files in this cleanup" className="max-h-52 overflow-y-auto rounded border border-line text-xs">
          {plan.items
            .toSorted((a, b) => b.size - a.size)
            .slice(0, 500)
            .map((i) => (
              <li key={i.path} className="flex justify-between gap-3 border-b border-line/60 px-2 py-1 last:border-0">
                <span className="min-w-0 truncate" title={i.path}>
                  {i.path}
                </span>
                <span className="shrink-0 text-muted tabular-nums">{bytes(i.size)}</span>
              </li>
            ))}
        </ul>
      </Section>
      <div className="space-y-2 pt-4">
        <Checkbox checked={sure} onChange={setSure}>
          I have reviewed these files.
        </Checkbox>
        {forGood && (
          <div>
            <Checkbox checked={permanent} onChange={setPermanent}>
              Delete them permanently. I understand they cannot be restored.
            </Checkbox>
          </div>
        )}
        {error && <Notice tone="error">{error}</Notice>}
      </div>
    </Dialog>
  )
}

const ACTION = { quarantine: 'moved to quarantine', permanent: 'deleted permanently', purge: 'removed from quarantine permanently', restore: 'restored' }

export function resultText(r: CleanupResult): string {
  const skipped = r.skippedCount ? ` ${plural(r.skippedCount, 'file')} skipped${r.skipped[0] ? `, for example ${r.skipped[0].path}: ${r.skipped[0].reason}` : ''}.` : ''
  return `${plural(r.files, 'file')} (${bytes(r.size)}) ${ACTION[r.action]}.${skipped}`
}

function Cleanup({ onChanged }: { onChanged: () => void }) {
  const q = useQuery('candidates', api.cleanupCandidates)
  const [picked, setPicked] = useState<Set<string>>(new Set())
  const [plan, setPlan] = useState<Plan>()
  const [result, setResult] = useState<CleanupResult>()
  const { busy, error, run } = useAction()
  const rows = useMemo(() => (q.data ?? []).filter((c) => c.files > 0).sort((a, b) => b.size - a.size), [q.data])
  const chosen = rows.filter((r) => picked.has(r.id) && !r.blockedBy)
  const toggle = (c: Candidate, on: boolean) =>
    setPicked((p) => {
      const n = new Set(p)
      if (on) n.add(c.id)
      else n.delete(c.id)
      return n
    })
  return (
    <Card
      title="Cleanup suggestions"
      note="Only caches, temporary files, old logs and crash dumps. Documents, downloads, pictures, games and projects are never included. Nothing is selected for you."
      actions={
        <>
          <Button onClick={() => void run('check', q.reload)} busy={busy === 'check'}>
            Check again
          </Button>
          <Button kind="primary" disabled={!chosen.length} busy={busy === 'plan'} onClick={async () => setPlan(await run('plan', () => api.cleanupPlan(chosen.map((c) => c.id))))}>
            Review {chosen.length ? bytes(chosen.reduce((a, c) => a + c.size, 0)) : 'selection'}
          </Button>
        </>
      }
    >
      <div className="space-y-2">
        {error && <Notice tone="error">{error}</Notice>}
        {result && <Notice tone="good">{resultText(result)}</Notice>}
      </div>
      <State query={q}>
        {!rows.length ? (
          <Empty>Nothing to clean up. Recent files are left alone.</Empty>
        ) : (
          <ul>
            {rows.map((c) => (
              <li key={c.id} className="flex items-start justify-between gap-4 border-b border-line/60 py-3 last:border-0">
                <Checkbox checked={picked.has(c.id) && !c.blockedBy} disabled={!!c.blockedBy} onChange={(on) => toggle(c, on)}>
                  <span className="font-medium">{c.title}</span>
                  <span className="mt-0.5 block text-xs text-muted">
                    {c.reason} {c.consequence}
                    {c.minAgeDays > 0 && ` Only files older than ${plural(c.minAgeDays, 'day')}.`}
                  </span>
                  <span className="mt-0.5 block font-mono text-[11px] break-all text-muted">{c.root}</span>
                  {c.blockedBy && <span className="mt-1 block text-xs">Close {c.app} first.</span>}
                </Checkbox>
                <span className="shrink-0 text-right text-[13px]">
                  <span className="block font-medium tabular-nums">{bytes(c.size)}</span>
                  <span className="block text-xs text-muted">{plural(c.files, 'file')}</span>
                  <span className="mt-1 block">
                    <Tag tone={c.reversible ? 'good' : 'warning'}>{c.reversible ? 'Can be restored' : 'Too large for quarantine'}</Tag>
                  </span>
                </span>
              </li>
            ))}
          </ul>
        )}
      </State>
      {plan && (
        <Confirm
          plan={plan}
          onClose={() => setPlan(undefined)}
          onDone={(r) => {
            setPlan(undefined)
            setPicked(new Set())
            setResult(r)
            void q.reload()
            onChanged()
          }}
        />
      )}
    </Card>
  )
}

function QuarantineView({ q, onChanged }: { q: Query<Quarantine>; onChanged: () => void }) {
  const { settings } = useApp()
  const [picked, setPicked] = useState<Set<string>>(new Set())
  const [purge, setPurge] = useState<string[]>()
  const [result, setResult] = useState<CleanupResult>()
  const { busy, error, run } = useAction()
  const items = q.data?.items ?? []
  const ids = items.filter((i) => picked.has(i.id)).map((i) => i.id)
  const pickExpired = () => {
    const limit = Date.now() - settings.quarantineDays * 86_400_000
    setPicked(new Set(items.filter((i) => i.ts < limit).map((i) => i.id)))
  }
  const finish = (r: CleanupResult | undefined) => {
    setPurge(undefined)
    if (!r) return
    setResult(r)
    setPicked(new Set())
    onChanged()
  }
  return (
    <Card
      title="Quarantine"
      note={q.data && `${plural(items.length, 'file')}, ${bytes(q.data.size)}. Files stay here until you restore or remove them.`}
      actions={
        <>
          {q.data && q.data.expired > 0 && <Button onClick={pickExpired}>Select older than {plural(settings.quarantineDays, 'day')}</Button>}
          <Button disabled={!items.length} onClick={() => setPicked(ids.length === items.length ? new Set() : new Set(items.map((i) => i.id)))}>
            {ids.length && ids.length === items.length ? 'Select none' : 'Select all'}
          </Button>
          <Button kind="primary" disabled={!ids.length} busy={busy === 'restore'} onClick={async () => finish(await run('restore', () => api.quarantineRestore(ids)))}>
            Restore
          </Button>
          <Button kind="danger" disabled={!ids.length} onClick={() => setPurge(ids)}>
            Delete permanently
          </Button>
        </>
      }
    >
      <div className="space-y-2">
        {error && !purge && <Notice tone="error">{error}</Notice>}
        {result && <Notice tone="good">{resultText(result)}</Notice>}
      </div>
      <State query={q}>
        <Table
          label="Quarantined files"
          columns={[
            {
              key: 'pick',
              label: 'Select',
              render: (i) => (
                <input
                  type="checkbox"
                  aria-label={`Select ${i.original}`}
                  checked={picked.has(i.id)}
                  className="size-4 accent-(--accent)"
                  onChange={(e) => {
                    const n = new Set(picked)
                    if (e.target.checked) n.add(i.id)
                    else n.delete(i.id)
                    setPicked(n)
                  }}
                />
              ),
            },
            { key: 'path', long: true, label: 'Original location', value: (i) => i.original, render: (i) => <span title={i.original}>{i.original}</span> },
            { key: 'app', label: 'Application', value: (i) => i.app, wide: true },
            { key: 'ts', label: 'Moved', value: (i) => i.ts, render: (i) => dateTime(i.ts) },
            { key: 'size', label: 'Size', value: (i) => i.size, render: (i) => bytes(i.size), align: 'right' },
          ]}
          rows={items}
          rowKey={(i) => i.id}
          sort={{ key: 'ts', desc: true }}
          page={100}
          empty="The quarantine is empty."
        />
      </State>
      {purge && (
        <Dialog
          title="Delete permanently?"
          onClose={() => setPurge(undefined)}
          footer={
            <>
              <Button onClick={() => setPurge(undefined)}>Cancel</Button>
              <Button kind="danger" busy={busy === 'purge'} onClick={async () => finish(await run('purge', () => api.quarantinePurge(purge)))}>
                Delete {plural(purge.length, 'file')} permanently
              </Button>
            </>
          }
        >
          <p className="text-[13px]">
            {plural(purge.length, 'quarantined file')} ({bytes(items.filter((i) => purge.includes(i.id)).reduce((a, i) => a + i.size, 0))}) will be deleted. They cannot be restored afterwards.
          </p>
          {error && <Notice tone="error">{error}</Notice>}
        </Dialog>
      )}
    </Card>
  )
}

function History({ q }: { q: Query<CleanupResult[]> }) {
  const [open, setOpen] = useState<CleanupResult>()
  return (
    <Card title="Cleanup history">
      <State query={q}>
        <Table
          label="Cleanup history"
          columns={[
            { key: 'ts', label: 'When', value: (r) => r.ts, render: (r) => dateTime(r.ts) },
            { key: 'action', label: 'Action', value: (r) => r.action, render: (r) => words(ACTION[r.action]) },
            { key: 'apps', label: 'Applications', value: (r) => r.apps.join(', '), wide: true },
            { key: 'files', label: 'Files', value: (r) => r.files, render: (r) => count(r.files), align: 'right' },
            { key: 'skipped', label: 'Skipped', value: (r) => r.skippedCount, render: (r) => count(r.skippedCount), align: 'right' },
            { key: 'size', label: 'Size', value: (r) => r.size, render: (r) => bytes(r.size), align: 'right' },
          ]}
          rows={q.data ?? []}
          rowKey={(r) => r.id}
          sort={{ key: 'ts', desc: true }}
          onOpen={setOpen}
          openLabel={(r) => `Cleanup on ${dateTime(r.ts)}`}
          empty="No cleanup has been run."
        />
      </State>
      {open && (
        <Dialog title={`Cleanup on ${dateTime(open.ts)}`} onClose={() => setOpen(undefined)}>
          <Facts items={[['Result', resultText({ ...open, skippedCount: 0 })], ['Applications', open.apps.join(', ') || 'None'], ['Skipped', plural(open.skippedCount, 'file')]]} />
          <ul className="mt-3 space-y-1 text-xs text-muted">
            {open.skipped.map((s) => (
              <li key={s.path} className="break-all">
                {s.path}: {s.reason}
              </li>
            ))}
          </ul>
        </Dialog>
      )}
    </Card>
  )
}

type Tab = 'space' | 'cleanup' | 'quarantine' | 'history'

export function Storage() {
  const { settings } = useApp()
  const [tab, setTab] = useState<Tab>('space')
  const volumes = useQuery('volumes', api.volumes, { every: 60_000 })
  const status = useQuery('scan-status', api.scanStatus, { on: ['scan'], every: 1000 })
  const result = useQuery('scan-result', api.scanResult, { on: ['scan'] })
  const quarantine = useQuery('quarantine', api.quarantine)
  const history = useQuery('cleanup-history', api.cleanupHistory)
  const changed = () => {
    void quarantine.reload()
    void history.reload()
    void volumes.reload()
  }
  return (
    <Page title="Storage & Cleanup" intro="See what fills your drives and remove what applications can create again. Nothing is removed without a preview and your confirmation." actions={<SystemSettings page="storage">Windows storage settings</SystemSettings>}>
      <State query={volumes}>
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {volumes.data?.map(({ volume: v, ...d }) => (
            <Card key={v.mount} title={`${v.mount.replace('\\', '')} ${v.label}`.trim()} note={`${bytes(v.free)} free of ${bytes(v.total)}, ${v.fs}`}>
              <Meter value={share(v.total - v.free, v.total)} label={`Drive ${v.mount} used`} limit={100 - settings.thresholds.storageFreePct} />
              <p className="mt-2 text-xs text-muted">{forecastText({ volume: v, ...d })}</p>
            </Card>
          ))}
        </div>
      </State>
      <Tabs
        label="Storage views"
        value={tab}
        onChange={setTab}
        tabs={[
          ['space', 'Space'],
          ['cleanup', 'Cleanup'],
          ['quarantine', `Quarantine${quarantine.data?.items.length ? ` (${count(quarantine.data.items.length)})` : ''}`],
          ['history', 'History'],
        ]}
      />
      {tab === 'space' && volumes.data && <Scan volumes={volumes.data} status={status} result={result} />}
      {tab === 'cleanup' && <Cleanup onChanged={changed} />}
      {tab === 'quarantine' && <QuarantineView q={quarantine} onChanged={changed} />}
      {tab === 'history' && <History q={history} />}
    </Page>
  )
}
