import { useState } from 'react'
import { ActionButton, Reveal } from '../components/shared'
import { Button, Card, Dialog, Empty, Notice, Page, Select, State, Tag } from '../components/ui'
import { useActions } from '../lib/actions'
import { api } from '../lib/api'
import { dateTime, plural } from '../lib/format'
import { useAction, useQuery } from '../lib/hooks'
import { SYSTEM, WINDOWS } from '../lib/platform'
import type { Comparison, SnapshotInfo } from '../lib/types'

const CHANGE = { added: ['accent', 'Added'], removed: ['warning', 'Removed'], modified: ['plain', 'Changed'] } as const

function Differences({ c, live }: { c: Comparison; live: boolean }) {
  const { start } = useActions()
  const [section, setSection] = useState('all')
  const sections = [...new Set(c.differences.map((d) => d.section))]
  const rows = c.differences.filter((d) => section === 'all' || d.section === section)
  return (
    <Card
      title={`${c.old.name} compared with ${c.new.name.toLowerCase() === 'now' ? 'now' : c.new.name}`}
      note={`${plural(c.differences.length, 'difference')} since ${dateTime(c.old.ts)}.`}
      actions={sections.length > 1 && <Select label="Part" value={section} onChange={setSection} options={[['all', 'All'], ...sections.map((s) => [s, s] as const)]} />}
    >
      {c.notCompared.length > 0 && <Notice tone="warning">Some parts could not be read and were not compared: {c.notCompared.join('; ')}</Notice>}
      {rows.length ? (
        <ul aria-label="Differences">
          {rows.slice(0, 400).map((d) => (
            <li key={d.section + d.item} className="flex flex-wrap items-start justify-between gap-3 border-b border-line/60 py-2 text-[13px] last:border-0">
              <span className="min-w-0 flex-1 basis-72">
                <span className="flex flex-wrap items-center gap-2">
                  <Tag tone={CHANGE[d.change][0]}>{CHANGE[d.change][1]}</Tag>
                  <span className="font-medium break-all">{d.item}</span>
                  <span className="text-xs text-muted">{d.section}</span>
                </span>
                <span className="mt-0.5 block text-xs break-all text-muted">
                  {d.before}
                  {d.before && d.after && ' → '}
                  {d.after}
                </span>
              </span>
              {d.restore && live && <Button onClick={() => start(d.restore!)}>Put back</Button>}
            </li>
          ))}
        </ul>
      ) : (
        <Empty>Nothing is different.</Empty>
      )}
      {rows.length > 400 && <p className="pt-3 text-xs text-muted">The first 400 are shown. Choose a part to see fewer, or export both snapshots.</p>}
    </Card>
  )
}

export function Snapshots() {
  const { start } = useActions()
  const q = useQuery('snapshots', api.snapshots, { on: ['snapshots'] })
  const { busy, error, run } = useAction()
  const [name, setName] = useState('')
  const [result, setResult] = useState<{ c: Comparison; id: string; other: string }>()
  const [file, setFile] = useState<string>()
  const [remove, setRemove] = useState<SnapshotInfo>()
  const compare = async (id: string, other: string) => {
    const c = await run(`compare${id}`, () => api.compareSnapshot(id, other === 'now' ? null : other))
    if (c) setResult({ c, id, other })
  }
  return (
    <Page title="System Snapshots" intro="Records how this computer is set up, so you can see later what changed.">
      <Notice>A snapshot is a list of names and settings. It is not a backup: it contains no files, and it cannot bring back programs or {SYSTEM}.</Notice>
      <Card title="Take a snapshot" note={`Software, startup, services, ${WINDOWS ? 'firewall rules, ' : ''}important ${SYSTEM} settings, hardware and Sentinel's own settings.`}>
        <form
          className="flex flex-wrap items-center gap-3"
          onSubmit={(e) => {
            e.preventDefault()
            void run('take', async () => {
              await api.takeSnapshot(name)
              setName('')
              await q.reload()
            })
          }}
        >
          <input
            aria-label="Name of the snapshot"
            placeholder="For example: before the update"
            value={name}
            maxLength={80}
            onChange={(e) => setName(e.target.value)}
            className="w-72 rounded-md border border-line bg-surface px-2.5 py-1.5 text-[13px]"
          />
          <Button type="submit" kind="primary" busy={busy === 'take'} disabled={!name.trim()}>
            Take snapshot
          </Button>
        </form>
      </Card>
      {error && <Notice tone="error">{error}</Notice>}
      {file && (
        <Notice tone="good" action={<Reveal path={file} />}>
          The snapshot was exported.
        </Notice>
      )}
      <Card title="Saved snapshots">
        <State query={q} empty="No snapshots yet.">
          <ul>
            {q.data?.map((s) => (
              <li key={s.id} className="flex flex-wrap items-center justify-between gap-3 border-b border-line/60 py-2.5 text-[13px] last:border-0">
                <span className="min-w-0 flex-1 basis-64">
                  <span className="block font-medium break-words">{s.name}</span>
                  <span className="block text-xs text-muted">
                    {dateTime(s.ts)}.{' '}
                    {Object.entries(s.sections)
                      .map(([k, n]) => `${k} ${n}`)
                      .join(', ')}
                    {s.missing.length > 0 && `. Not available: ${s.missing.join('; ')}`}
                  </span>
                </span>
                <span className="flex flex-wrap items-center gap-2">
                  <Select
                    label={`Compare ${s.name} with`}
                    hideLabel
                    value={result?.id === s.id ? result.other : ''}
                    onChange={(o) => o && void compare(s.id, o)}
                    options={[['', 'Compare with…'], ['now', 'This computer now'], ...(q.data ?? []).filter((x) => x.id !== s.id).map((x) => [x.id, x.name] as const)]}
                  />
                  <Button onClick={() => start({ action: 'settings.restore', snapshot: s.id })}>Restore Sentinel's settings</Button>
                  <Button onClick={async () => setFile(await run('export', () => api.exportSnapshot(s.id)))}>Export</Button>
                  <Button kind="quiet" onClick={() => setRemove(s)}>
                    Remove
                  </Button>
                </span>
              </li>
            ))}
          </ul>
        </State>
      </Card>
      {result && <Differences key={result.id + result.other} c={result.c} live={result.other === 'now'} />}
      {WINDOWS && result?.other === 'now' && (
        <p className="text-xs text-muted">
          Put back is offered only for switches that Sentinel can also set: startup entries, scheduled tasks, services of installed programs and Sentinel's own firewall rules. Each one is previewed and confirmed on its own.
        </p>
      )}
      {remove && (
        <Dialog
          title={`Remove "${remove.name}"?`}
          onClose={() => setRemove(undefined)}
          footer={
            <>
              <Button onClick={() => setRemove(undefined)}>Cancel</Button>
              <ActionButton
                kind="danger"
                run={async () => {
                  await api.deleteSnapshot(remove.id)
                  if (result && [result.id, result.other].includes(remove.id)) setResult(undefined)
                  setRemove(undefined)
                  await q.reload()
                }}
              >
                Remove snapshot
              </ActionButton>
            </>
          }
        >
          <p className="text-[13px]">The record is deleted and cannot be recovered. Nothing on the computer changes.</p>
        </Dialog>
      )}
    </Page>
  )
}
