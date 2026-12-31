import { useMemo, useState } from 'react'
import { WindowsSettings } from '../components/shared'
import { Table, type Column } from '../components/Table'
import { Button, Card, Dialog, Facts, Notice, Page, SearchBox, Select, State, Tag } from '../components/ui'
import { useActions } from '../lib/actions'
import { api } from '../lib/api'
import { count } from '../lib/format'
import { useQuery } from '../lib/hooks'
import type { FirewallRule } from '../lib/types'

/** Store apps name their rules by reference. When Windows no longer knows the text, the package name is what is left. */
export const ruleName = (r: FirewallRule) => r.label ?? (r.name.startsWith('@{') ? r.name.slice(2).split('_')[0] : r.name)
const address = (r: FirewallRule) => (r.remote === '*' ? 'Every address' : r.remote.replace('/255.255.255.255', '').replace(/\/128$/, ''))

const COLUMNS: Column<FirewallRule>[] = [
  { key: 'name', label: 'Rule', value: ruleName },
  { key: 'action', label: 'Effect', value: (r) => (r.block ? 'Blocks' : 'Allows'), render: (r) => <Tag tone={r.block ? 'warning' : 'plain'}>{r.block ? 'Blocks' : 'Allows'}</Tag> },
  { key: 'direction', label: 'Direction', value: (r) => (r.outbound ? 'Outgoing' : 'Incoming') },
  { key: 'enabled', label: 'State', value: (r) => (r.enabled ? 'On' : 'Off') },
  { key: 'program', label: 'Program', value: (r) => r.program?.split('\\').pop() ?? 'Every program', wide: true },
  { key: 'remote', label: 'Address', value: address, wide: true },
]

function Create({ programs, onClose }: { programs: [string, string][]; onClose: () => void }) {
  const { start } = useActions()
  const [program, setProgram] = useState('')
  const [address, setAddress] = useState('')
  const [direction, setDirection] = useState<'out' | 'in'>('out')
  return (
    <Dialog
      title="Block a program or an address"
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button
            kind="primary"
            disabled={!program && !address.trim()}
            onClick={() => {
              onClose()
              start({ action: 'firewall.block', program: program || null, address: address.trim() || null, outbound: direction === 'out' })
            }}
          >
            Preview
          </Button>
        </>
      }
    >
      <div className="space-y-4 text-[13px]">
        <p>The rule applies to the program, the address, or only to both together if you fill in both. You see what it does before anything changes.</p>
        <label className="block">
          Program
          <select value={program} onChange={(e) => setProgram(e.target.value)} className="mt-1 block w-full rounded-md border border-line bg-surface px-2.5 py-1.5">
            <option value="">Every program</option>
            {programs.map(([path, name]) => (
              <option key={path} value={path}>
                {name}
              </option>
            ))}
          </select>
          <span className="mt-1 block text-xs text-muted">Programs that are running now and are not part of Windows.</span>
        </label>
        <label className="block">
          Address
          <input type="text" spellCheck={false} value={address} placeholder="203.0.113.7" onChange={(e) => setAddress(e.target.value)} className="mt-1 block w-full rounded-md border border-line bg-surface px-2.5 py-1.5" />
          <span className="mt-1 block text-xs text-muted">One IP address. Leave it empty for every address. Website names are not possible, because their addresses change.</span>
        </label>
        <Select
          label="Direction"
          value={direction}
          onChange={setDirection}
          options={[
            ['out', 'Outgoing: from this computer'],
            ['in', 'Incoming: to this computer'],
          ]}
        />
      </div>
    </Dialog>
  )
}

export function Firewall() {
  const { start } = useActions()
  const q = useQuery('firewall', api.firewallView, { on: ['actions'] })
  const processes = useQuery('processes', api.processes)
  const [text, setText] = useState('')
  const [show, setShow] = useState('enabled')
  const [creating, setCreating] = useState(false)
  const [open, setOpen] = useState<FirewallRule>()
  const d = q.data
  const own = d?.rules.filter((r) => r.own) ?? []
  const programs = useMemo(
    () => [...new Map((processes.data ?? []).filter((p) => p.exe && !/^[a-z]:\\windows\\/i.test(p.exe) && !p.own).map((p) => [p.exe!, `${p.name} (${p.exe})`] as const))].sort((a, b) => a[1].localeCompare(b[1])),
    [processes.data],
  )
  const rows = useMemo(() => {
    const t = text.trim().toLowerCase()
    const test: Record<string, (r: FirewallRule) => boolean> = { all: () => true, enabled: (r) => r.enabled, block: (r) => r.block, in: (r) => r.enabled && !r.outbound && !r.block }
    return (d?.rules ?? []).filter((r) => test[show](r) && (!t || [ruleName(r), r.program, r.remote, r.localPorts].some((v) => v?.toLowerCase().includes(t))))
  }, [d, text, show])
  const off = d?.profiles.filter(([, on]) => !on) ?? []
  return (
    <Page
      title="Firewall Management"
      intro="Sentinel uses Windows Firewall. It adds only rules that you confirm and never turns the firewall off."
      actions={
        <>
          <WindowsSettings page="firewall">Firewall settings in Windows</WindowsSettings>
          <Button kind="primary" onClick={() => setCreating(true)}>
            Block a program or address
          </Button>
        </>
      }
    >
      <State query={q}>
        {d && (
          <>
            <Card title="Protection">
              <ul className="flex flex-wrap gap-x-8 gap-y-2 text-[13px]">
                {d.profiles.map(([name, on]) => (
                  <li key={name} className="flex items-center gap-2">
                    {name} <Tag tone={on ? 'good' : 'critical'}>{on ? 'On' : 'Off'}</Tag>
                  </li>
                ))}
              </ul>
              {off.length > 0 && (
                <div className="mt-3">
                  <Notice tone="warning">Windows Firewall is turned off for {off.map(([n]) => n.toLowerCase()).join(' and ')}. Rules have no effect there. If another security program has taken over, this can be intended.</Notice>
                </div>
              )}
            </Card>
            <Card title="Rules made with Sentinel" note="Only these can be changed here.">
              {own.length ? (
                <ul>
                  {own.map((r) => (
                    <li key={r.name} className="flex flex-wrap items-center justify-between gap-3 border-b border-line/60 py-2 text-[13px] last:border-0">
                      <span className="min-w-0">
                        <span className="block font-medium break-words">{r.name}</span>
                        <span className="block text-xs break-all text-muted">
                          {r.outbound ? 'Outgoing' : 'Incoming'}, {r.program ?? 'every program'}, {address(r).toLowerCase()}
                        </span>
                      </span>
                      <span className="flex items-center gap-2">
                        <Tag tone={r.enabled ? 'warning' : 'plain'}>{r.enabled ? 'Blocking' : 'Off'}</Tag>
                        <Button onClick={() => start({ action: 'firewall.set', name: r.name, enabled: !r.enabled })}>{r.enabled ? 'Turn off' : 'Turn on'}</Button>
                        <Button onClick={() => start({ action: 'firewall.remove', name: r.name })}>Remove</Button>
                      </span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-[13px] text-muted">You have not created any rule with Sentinel.</p>
              )}
            </Card>
            <Card title="All rules" note={`${count(d.rules.length)} rules in Windows Firewall. Windows and installed programs created most of them.`}>
              <div className="mb-3 flex flex-wrap items-center gap-3">
                <SearchBox label="Search rule, program or port" value={text} onChange={setText} />
                <Select
                  label="Show"
                  value={show}
                  onChange={setShow}
                  options={[
                    ['enabled', 'Active rules'],
                    ['block', 'Blocking rules'],
                    ['in', 'Allows incoming connections'],
                    ['all', 'All rules'],
                  ]}
                />
              </div>
              <Table
                label="Firewall rules"
                columns={COLUMNS}
                rows={rows}
                rowKey={(r) => String(d.rules.indexOf(r))}
                sort={{ key: 'name', desc: false }}
                onOpen={setOpen}
                openLabel={ruleName}
                empty="No rule matches these filters."
                page={50}
              />
            </Card>
          </>
        )}
      </State>
      {creating && <Create programs={programs} onClose={() => setCreating(false)} />}
      {open && (
        <Dialog title={ruleName(open)} onClose={() => setOpen(undefined)}>
          <Facts
            items={[
              ['Effect', `${open.block ? 'Blocks' : 'Allows'} ${open.outbound ? 'outgoing' : 'incoming'} connections`],
              ['State', open.enabled ? 'On' : 'Off'],
              [
                'Program',
                <span key="p" className="font-mono text-xs">
                  {open.program ?? 'Every program'}
                </span>,
              ],
              ['Address', address(open)],
              ['Protocol', open.protocol],
              ['Local ports', open.localPorts ?? 'All'],
              ['Networks', open.profiles],
              ['Description', open.description?.startsWith('@') ? null : open.description],
              ['Made by', open.own ? 'You, with Sentinel' : 'Windows, a program or an administrator. Sentinel does not change this rule.'],
            ]}
          />
        </Dialog>
      )}
    </Page>
  )
}
