import { useState, type ReactNode } from 'react'
import { SIGNATURE, SystemSettings } from '../components/shared'
import { Table, type Column } from '../components/Table'
import { Button, Card, Checkbox, Dialog, Facts, Notice, Page, SearchBox, State, Tabs, Tag } from '../components/ui'
import { useActions } from '../lib/actions'
import { api } from '../lib/api'
import { ago, dateTime } from '../lib/format'
import { go, useQuery } from '../lib/hooks'
import { SYSTEM, WINDOWS } from '../lib/platform'
import type { ActionRequest, Change, ManagedEntry, ManagedService, ScheduledTask } from '../lib/types'

const isOn = (e: ManagedEntry) => e.enabled !== false
const OnOff = ({ on }: { on: boolean }) => <Tag tone={on ? 'accent' : 'plain'}>{on ? 'On' : 'Off'}</Tag>
const publisher = { key: 'publisher', label: 'Publisher', value: (s: { publisher: string | null }) => s.publisher, render: (s: { publisher: string | null; missing: boolean }) => (s.missing ? <Tag tone="warning">File not found</Tag> : (s.publisher ?? <span className="text-muted">Unknown</span>)) }

const ENTRIES: Column<ManagedEntry>[] = [
  { key: 'name', label: 'Name', value: (e) => e.name },
  { key: 'state', label: 'State', value: (e) => (isOn(e) ? 1 : 0), render: (e) => <OnOff on={isOn(e)} /> },
  publisher,
  { key: 'location', label: 'Registered in', value: (e) => e.location, wide: true },
  { key: 'seen', label: 'First seen', value: (e) => e.firstSeen, render: (e) => ago(e.firstSeen), wide: true },
]
const TASKS: Column<ScheduledTask>[] = [
  { key: 'name', label: 'Task', value: (t) => t.name },
  { key: 'state', label: 'State', value: (t) => (t.enabled ? 1 : 0), render: (t) => <OnOff on={t.enabled} /> },
  { key: 'trigger', label: 'Runs', value: (t) => t.trigger },
  publisher,
  { key: 'last', label: 'Last run', value: (t) => t.lastRun, render: (t) => ago(t.lastRun), wide: true },
]
const START: Record<string, string> = { automatic: 'Automatically', delayed: 'Automatically, a little later', manual: 'When needed' }
const SERVICES: Column<ManagedService>[] = [
  { key: 'name', label: 'Service', value: (s) => s.displayName },
  { key: 'start', label: 'Starts', value: (s) => START[s.start ?? ''] ?? s.start },
  { key: 'state', label: 'Now', value: (s) => s.state },
  publisher,
]
const CHANGES: Column<Change>[] = [
  { key: 'when', label: 'When', value: (c) => c.ts, render: (c) => dateTime(c.ts) },
  { key: 'item', label: 'Entry', value: (c) => c.item },
  { key: 'detail', label: 'Change', long: true, value: (c) => c.detail },
]

const SHOWN = `Sentinel shows this on ${SYSTEM} but does not change it. ${SYSTEM === 'macOS' ? 'You can turn it off under Login Items in System Settings.' : 'You can turn it off in the startup settings of your desktop, or with systemctl if it is a service.'}`

type Item = { kind: 'entry'; e: ManagedEntry } | { kind: 'task'; e: ScheduledTask } | { kind: 'service'; e: ManagedService }

function Detail({ item, onClose }: { item: Item; onClose: () => void }) {
  const { start } = useActions()
  const e = item.e
  let request: ActionRequest | undefined
  let label: string
  let why: ReactNode
  if (item.kind === 'entry') {
    if (!WINDOWS) why = SHOWN
    else if (item.e.changeable) request = { action: 'startup.set', location: item.e.location, name: item.e.name, command: item.e.command, enabled: !isOn(item.e) }
    else why = 'Windows runs this entry once and then removes it, so there is no switch for it.'
    label = isOn(item.e) ? 'Stop at startup' : 'Allow at startup'
  } else if (item.kind === 'task') {
    if (item.e.windows) why = 'This task belongs to Windows. Sentinel does not change it.'
    else request = { action: 'task.set', path: item.e.path, enabled: !item.e.enabled }
    label = item.e.enabled ? 'Turn off' : 'Turn on'
  } else {
    const automatic = item.e.start !== 'manual'
    if (!WINDOWS) why = SHOWN
    else request = { action: 'service.set', name: item.e.name, automatic: !automatic }
    label = automatic ? 'Start only when needed' : 'Start automatically'
  }
  const file = item.kind === 'service' ? item.e.path : item.e.exe
  return (
    <Dialog
      title={item.kind === 'service' ? item.e.displayName : e.name}
      onClose={onClose}
      footer={
        <>
          {e.appKey && <Button onClick={() => go('security', { app: e.appKey! })}>Open application</Button>}
          {request && (
            <Button
              kind="primary"
              onClick={() => {
                onClose()
                start(request)
              }}
            >
              {label}
            </Button>
          )}
        </>
      }
    >
      <div className="space-y-3">
        {e.own && <Notice>This belongs to Sentinel itself.</Notice>}
        {e.missing && <Notice tone="warning">The program that this entry starts was not found. It may be left over from software that was removed.</Notice>}
        <Facts
          items={[
            ['Belongs to', e.appName ?? 'Not identified'],
            ['Publisher', e.publisher ?? 'Unknown'],
            ['Signature', e.signature ? SIGNATURE[e.signature] : 'Not checked'],
            file && ['Program', <span key="f" className="font-mono text-xs">{file}</span>],
            item.kind === 'entry' && ['Command', <span key="c" className="font-mono text-xs">{item.e.command}</span>],
            item.kind === 'entry' && ['Registered in', item.e.location],
            item.kind === 'entry' && ['First seen by Sentinel', item.e.firstSeen ? dateTime(item.e.firstSeen) : 'Not recorded'],
            item.kind === 'task' && ['Task', item.e.path],
            item.kind === 'task' && ['Runs', item.e.trigger],
            item.kind === 'task' && ['Created by', item.e.author ?? 'Unknown'],
            item.kind === 'task' && ['Last run', item.e.lastRun ? dateTime(item.e.lastRun) : 'Never'],
            item.kind === 'service' && ['Service', item.e.name],
            item.kind === 'service' && ['Starts', START[item.e.start ?? ''] ?? item.e.start],
          ]}
        />
        {why && <p className="text-[13px] text-muted">{why}</p>}
        <p className="text-xs text-muted">Sentinel does not show how much an entry slows down startup, because {SYSTEM} gives no reliable value for it{WINDOWS && ' without administrator rights'}.</p>
      </div>
    </Dialog>
  )
}

type Tab = 'entries' | 'tasks' | 'services' | 'changes'

export function Startup() {
  const [tab, setTab] = useState<Tab>('entries')
  const [text, setText] = useState('')
  const [windows, setWindows] = useState(false)
  const [item, setItem] = useState<Item>()
  const q = useQuery('startup-manager', api.startupManager, { on: ['actions'], every: 60_000 })
  const d = q.data
  const t = text.trim().toLowerCase()
  const hit = (...v: (string | null | undefined)[]) => !t || v.some((x) => x?.toLowerCase().includes(t))
  return (
    <Page title="Startup Manager" intro={`Everything Sentinel can find that starts by itself.${WINDOWS ? ' Turning an entry off keeps it, so you can turn it on again.' : ''}`} actions={<SystemSettings page="startup">Startup apps in Windows</SystemSettings>}>
      <Card>
        <Tabs
          label="Startup views"
          value={tab}
          onChange={setTab}
          tabs={[
            ['entries', 'Programs'],
            ...(WINDOWS ? [['tasks', 'Scheduled tasks'] as const] : []),
            ['services', 'Services'],
            ['changes', 'Changes'],
          ]}
        />
        <div className="flex flex-wrap items-center gap-3 py-3">
          <SearchBox label="Search name or publisher" value={text} onChange={setText} />
          {tab === 'tasks' && (
            <Checkbox checked={windows} onChange={setWindows}>
              Include tasks of Windows
            </Checkbox>
          )}
          {d && <span className="text-xs text-muted">Read {ago(d.checked).toLowerCase()}</span>}
        </div>
        <State query={q}>
          {d && tab === 'entries' && <Table label="Startup programs" columns={ENTRIES} rows={d.entries.filter((e) => hit(e.name, e.publisher, e.appName))} rowKey={(e) => e.location + e.name + e.command} sort={{ key: 'state', desc: true }} onOpen={(e) => setItem({ kind: 'entry', e })} openLabel={(e) => e.name} empty="No startup entry matches." />}
          {d && tab === 'tasks' && (
            <>
              {d.tasksError && <Notice tone="error">{d.tasksError}</Notice>}
              <Table label="Scheduled tasks" columns={TASKS} rows={d.tasks.filter((e) => (windows || !e.windows) && hit(e.name, e.publisher, e.author))} rowKey={(e) => e.path} sort={{ key: 'name', desc: false }} onOpen={(e) => setItem({ kind: 'task', e })} openLabel={(e) => e.name} empty="No task that runs at startup or sign-in matches." />
            </>
          )}
          {d && tab === 'services' && <Table label="Services" columns={SERVICES} rows={d.services.filter((e) => hit(e.name, e.displayName, e.publisher))} rowKey={(e) => e.name} sort={{ key: 'name', desc: false }} onOpen={(e) => setItem({ kind: 'service', e })} openLabel={(e) => e.displayName} empty="No service matches." />}
          {d && tab === 'changes' && <Table label="Startup changes" columns={CHANGES} rows={d.changes.filter((c) => hit(c.item, c.detail))} rowKey={(c) => `${c.ts}${c.item}${c.detail}`} sort={{ key: 'when', desc: true }} empty="No change has been seen since Sentinel started to watch." />}
        </State>
        <p className="mt-3 text-xs text-muted">
          {
            {
              entries: !WINDOWS ? (SYSTEM === 'macOS' ? 'Read from the launch agents of your account and of the computer. Login items that a program registers in its own bundle are not included, because macOS lists them only in System Settings.' : 'Read from the autostart folders of your account and of the computer, and from your own systemd services.') : 'Read from the Run and RunOnce keys of the registry and the two Startup folders. Shell extensions, drivers, browser add-ons and Store apps that start in the background are not included.',
              tasks: 'Read from the Task Scheduler: tasks that run at sign-in or when Windows starts. Tasks that run at a certain time are not included.',
              services: WINDOWS ? 'Services of installed programs. Services that are part of Windows are left out, because Sentinel does not change them.' : `Services that do not come with ${SYSTEM} itself.`,
              changes: 'Entries that were added, removed, turned on or turned off, by you or by a program.',
            }[tab]
          }
        </p>
      </Card>
      {item && <Detail item={item} onClose={() => setItem(undefined)} />}
    </Page>
  )
}
