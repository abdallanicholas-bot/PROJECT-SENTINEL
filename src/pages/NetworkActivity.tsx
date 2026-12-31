import { useMemo, useState } from 'react'
import { AddressOwner, connectionColumns, endpoint, scopeLabel, SystemSettings } from '../components/shared'
import { Table, type Column } from '../components/Table'
import { Button, Card, Checkbox, Dialog, Facts, Notice, Page, SearchBox, Section, Select, State } from '../components/ui'
import { useActions } from '../lib/actions'
import { api } from '../lib/api'
import { ago, dateTime, plural } from '../lib/format'
import { go, useQuery } from '../lib/hooks'
import { SYSTEM, WINDOWS } from '../lib/platform'
import { useApp } from '../lib/settings'
import type { Connection } from '../lib/types'

const COLUMNS: Column<Connection>[] = [
  { key: 'process', label: 'Process', value: (c) => c.process },
  ...connectionColumns,
  { key: 'first', label: 'First seen', value: (c) => c.firstSeen, render: (c) => ago(c.firstSeen), wide: true },
  { key: 'last', label: 'Last seen', value: (c) => c.lastSeen, render: (c) => (c.active ? 'Open now' : ago(c.lastSeen)), wide: true },
]

const id = (c: Connection) => [c.process, c.pid, c.protocol, c.localAddr, c.localPort, c.remoteAddr, c.remotePort, c.active].join('|')

const DAY = 86_400_000

function Detail({ c, contact, onClose }: { c: Connection; contact?: number; onClose: () => void }) {
  const { settings } = useApp()
  const { start } = useActions()
  const program = useQuery('processes', api.processes).data?.find((p) => p.pid === c.pid && p.name === c.process)?.exe
  const block = (path: string | null) => {
    onClose()
    start({ action: 'firewall.block', program: path, address: c.remoteAddr, outbound: true })
  }
  return (
    <Dialog title={`${c.process} connection`} onClose={onClose}>
      <Section title="Connection">
        <Facts
          items={[
            ['Process', `${c.process} (PID ${c.pid})`],
            ['Protocol', c.protocol],
            ['Remote', c.remoteAddr ? endpoint(c.remoteAddr, c.remotePort) : 'None, waiting for connections'],
            c.remoteAddr && ['Host name', c.hostname || (settings.resolveHostnames ? 'The address has no registered name' : 'Not looked up. Turn on host name lookups in Settings.')],
            ['Local', endpoint(c.localAddr, c.localPort)],
            ['State', c.state],
            ['Reaches', scopeLabel(c.scope)],
            ['First seen', dateTime(c.firstSeen)],
            !!contact && ['First contact', `${dateTime(contact)}, the first time this application reached this address while Sentinel was running`],
            ['Last seen', c.active ? 'Open now' : dateTime(c.lastSeen)],
          ]}
        />
        <div className="mt-3 flex flex-wrap gap-2">
          {c.appKey && <Button onClick={() => go('security', { app: c.appKey! })}>Open application</Button>}
          {c.active && c.pid > 0 && <Button onClick={() => go('processes', { pid: String(c.pid) })}>Open process</Button>}
        </div>
      </Section>
      {WINDOWS && c.remoteAddr && (
        <Section title="Block" note="An unfamiliar address is not a sign of an attack: most programs use many servers. You see the exact rule before anything changes.">
          <div className="flex flex-wrap gap-2">
            {program && <Button onClick={() => block(program)}>Block this address for {c.process}</Button>}
            <Button onClick={() => block(null)}>Block this address for every program</Button>
          </div>
        </Section>
      )}
      {c.remoteAddr && c.scope === 'internet' && (
        <Section title="Address owner" note="Sends this address to the public address registries (rdap.org). The owner is often a hosting company rather than the service itself.">
          {settings.onlineLookups ? <AddressOwner address={c.remoteAddr} /> : <Notice action={<Button onClick={() => go('settings', { section: 'privacy' })}>Settings</Button>}>Online lookups are turned off.</Notice>}
        </Section>
      )}
    </Dialog>
  )
}

export function NetworkActivity() {
  const { settings } = useApp()
  const [text, setText] = useState('')
  const [scope, setScope] = useState('all')
  const [closed, setClosed] = useState(false)
  const [fresh, setFresh] = useState(false)
  const endpoints = useQuery('endpoints', async () => ({ at: Date.now(), list: await api.endpoints() }), { every: 30_000 })
  const contact = useMemo(() => new Map((endpoints.data?.list ?? []).map((e) => [`${e.appKey}|${e.addr}`, e.firstSeen])), [endpoints.data])
  const [open, setOpen] = useState<Connection>()
  const q = useQuery(`connections:${closed}`, () => api.connections(closed), { on: ['connections'] })
  const rows = useMemo(() => {
    const recent = (endpoints.data?.at ?? 0) - DAY
    const t = text.trim().toLowerCase()
    return (q.data ?? []).filter((c) => (scope === 'all' || c.scope === scope) && (!fresh || (contact.get(`${c.appKey}|${c.remoteAddr}`) ?? 0) > recent) && (!t || [c.process, c.remoteAddr, c.hostname, c.state, String(c.remotePort ?? ''), String(c.localPort), String(c.pid)].some((v) => v?.toLowerCase().includes(t))))
  }, [q.data, text, scope, fresh, contact, endpoints.data])
  const scopes = [...new Set((q.data ?? []).map((c) => c.scope))].sort()
  const online = (q.data ?? []).filter((c) => c.active && c.scope === 'internet')
  return (
    <Page title="Network Activity" intro={q.data && `${plural(online.length, 'internet connection')} from ${plural(new Set(online.map((c) => c.appKey ?? c.process)).size, 'application')}. Sentinel sees who connects where, never the content.`} actions={<SystemSettings page="network">Network settings</SystemSettings>}>
      {!settings.monitorNetwork && (
        <Notice tone="warning" action={<Button onClick={() => go('settings', { section: 'monitoring' })}>Settings</Button>}>
          Network monitoring is turned off, so new connections are not recorded.
        </Notice>
      )}
      <Card>
        <div className="mb-3 flex flex-wrap items-center gap-3">
          <SearchBox label="Search process, address or port" value={text} onChange={setText} />
          <Select label="Reaches" value={scope} onChange={setScope} options={[['all', 'Anywhere'], ...scopes.map((s) => [s, scopeLabel(s)] as const)]} />
          <Checkbox checked={closed} onChange={setClosed}>
            Include closed connections
          </Checkbox>
          <Checkbox checked={fresh} onChange={setFresh}>
            First contact in the last 24 hours
          </Checkbox>
        </div>
        <State query={q}>
          <Table label="Connections" columns={COLUMNS} rows={rows} rowKey={id} sort={{ key: 'process', desc: false }} onOpen={setOpen} openLabel={(c) => `${c.process} to ${c.remoteAddr ?? 'local port ' + c.localPort}`} empty={q.data?.length ? 'No connection matches these filters.' : 'No connections are open.'} />
        </State>
        <p className="mt-3 text-xs text-muted">Very short connections can open and close between two checks and be missed. {WINDOWS ? 'Windows does not report the amount of data per connection to applications without administrator rights.' : `${SYSTEM} does not tell Sentinel which program connections of the system and of other accounts belong to.`}</p>
      </Card>
      {open && <Detail c={open} contact={contact.get(`${open.appKey}|${open.remoteAddr}`)} onClose={() => setOpen(undefined)} />}
    </Page>
  )
}
