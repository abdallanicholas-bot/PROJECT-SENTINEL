import { useMemo, useState } from 'react'
import { EventList, FindingList } from '../components/Findings'
import { ActionButton, connectionColumns, FileFacts, Reveal, WebLink, WindowsSettings } from '../components/shared'
import { Table, type Column } from '../components/Table'
import { Card, Checkbox, Dialog, Facts, Notice, Page, SearchBox, Section, State, Tabs, Tag } from '../components/ui'
import { api } from '../lib/api'
import { ago, bytes, plural } from '../lib/format'
import { go, useQuery } from '../lib/hooks'
import type { AppProfile, AppRow, StartupEntry } from '../lib/types'

export const SOURCE: Record<string, string> = { desktop: 'Desktop app', store: 'Microsoft Store', tool: 'Developer tool', observed: 'Not installed, seen running' }
const LEVEL = { ordinary: ['plain', 'Ordinary'], notable: ['accent', 'Notable'], investigate: ['warning', 'Investigate'] } as const

const APP_COLUMNS: Column<AppRow>[] = [
  { key: 'name', label: 'Application', value: (a) => a.name },
  { key: 'publisher', label: 'Publisher', value: (a) => a.publisher, render: (a) => a.publisher ?? <span className="text-muted">Unknown</span> },
  { key: 'source', label: 'Source', value: (a) => SOURCE[a.source], wide: true },
  { key: 'running', label: 'Memory', value: (a) => a.mem, render: (a) => (a.running ? bytes(a.mem) : <span className="text-muted">Not running</span>), align: 'right' },
  { key: 'online', label: 'Internet connections', value: (a) => a.online, align: 'right', wide: true },
  { key: 'startup', label: 'Startup entries', value: (a) => a.startup.length, align: 'right', wide: true },
  { key: 'score', label: 'Risk score', value: (a) => a.score, render: (a) => (a.score ? a.score : <span className="text-muted">No findings</span>), align: 'right' },
]

const STARTUP_COLUMNS: Column<StartupEntry>[] = [
  { key: 'name', label: 'Name', value: (s) => s.name },
  { key: 'app', label: 'Application', value: (s) => s.appName, render: (s) => s.appName ?? <span className="text-muted">Not identified</span> },
  { key: 'location', label: 'Registered in', value: (s) => s.location },
  { key: 'enabled', label: 'State', value: (s) => (s.enabled === false ? 'Disabled' : 'Enabled') },
  { key: 'command', label: 'Command', long: true, value: (s) => s.command, render: (s) => <span className="font-mono text-xs" title={s.command}>{s.command}</span>, wide: true },
]

function Profile({ d }: { d: AppProfile }) {
  const a = d.app
  const folder = a.installLocation ?? a.executables[0]
  return (
    <>
      <Section title="Summary">
        <p className="text-[13px]">{d.summary}</p>
        <p className="mt-2 text-xs text-muted">{d.visibility}</p>
      </Section>
      <Section title="Observations" note="Observed means Sentinel measured it. Inferred means Sentinel concluded it from what it measured.">
        <ul className="space-y-1.5 text-[13px]">
          {d.observations.map((o) => (
            <li key={o.text} className="flex items-start gap-2.5">
              <span className="w-24 shrink-0">
                <Tag tone={LEVEL[o.level][0]}>{LEVEL[o.level][1]}</Tag>
              </span>
              <span>
                {o.text} <span className="text-xs text-muted">({o.basis})</span>
              </span>
            </li>
          ))}
        </ul>
      </Section>
      <Section title="Findings">
        <FindingList findings={d.findings} empty="No findings for this application." link={false} />
      </Section>
      <Section title="Installation">
        <Facts
          items={[
            ['Publisher', a.publisher],
            ['Version', a.version],
            ['Source', SOURCE[a.source]],
            ['Installed', a.installDate],
            ['Size', a.size ? bytes(a.size) : null],
            ['Folder', a.installLocation && <span key="f" className="font-mono text-xs">{a.installLocation}</span>],
            d.update && ['Update', `${d.update.available} is available${d.update.certain ? '' : ', but the installed version is uncertain'}`],
            d.supportNote && ['Support', d.supportNote],
            ['Vulnerabilities', !d.coverage.identified ? 'Not matched to the vulnerability database' : !d.coverage.checked ? 'Not checked yet' : `${plural(d.vulnerabilities.length, 'record')} for this version, ${d.coverage.incomparable ? `${d.coverage.incomparable} could not be compared, ` : ''}checked ${ago(d.coverage.lastChecked).toLowerCase()}`],
            a.notes.length > 0 && ['Notes', a.notes.join(' ')],
          ]}
        />
        <div className="mt-3 flex flex-wrap gap-2">
          {folder && <Reveal path={folder} label="Open install location" />}
          {a.source !== 'observed' && <WindowsSettings page="apps">Installed apps in Windows</WindowsSettings>}
          {d.vendorUrl && <WebLink url={d.vendorUrl}>Vendor website</WebLink>}
        </div>
      </Section>
      {d.file && (
        <Section title="Main program">
          <FileFacts file={d.file} />
        </Section>
      )}
      <Section title="Running now">
        <Table
          label="Running processes"
          columns={[
            { key: 'name', label: 'Process', value: (p) => p.name },
            { key: 'pid', label: 'PID', value: (p) => p.pid, align: 'right' },
            { key: 'mem', label: 'Memory', value: (p) => p.mem, render: (p) => bytes(p.mem), align: 'right' },
          ]}
          rows={d.processes}
          rowKey={(p) => String(p.pid)}
          onOpen={(p) => go('processes', { pid: String(p.pid) })}
          openLabel={(p) => `${p.name}, PID ${p.pid}`}
          empty="Not running."
          page={20}
        />
      </Section>
      <Section title="Starts automatically">
        {d.startup.length || a.services.length ? (
          <ul className="list-disc space-y-1 pl-4 text-[13px]">
            {d.startup.map((s) => (
              <li key={s.location + s.name}>
                {s.name}: {s.location}
                {s.enabled === false && ' (disabled)'}
              </li>
            ))}
            {a.services.map((s) => (
              <li key={s}>{s}: Windows service</li>
            ))}
          </ul>
        ) : (
          <p className="text-[13px] text-muted">No startup entry or service belongs to this application.</p>
        )}
        <div className="mt-3">
          <WindowsSettings page="startup">Startup apps in Windows</WindowsSettings>
        </div>
      </Section>
      <Section title="Network" note="Connections seen while Sentinel was running.">
        <Table label="Connections of this application" columns={connectionColumns} rows={d.connections} rowKey={(c) => `${c.protocol}${c.localPort}${c.remoteAddr}${c.remotePort}${c.lastSeen}`} empty="No connections have been observed." page={20} />
      </Section>
      <Section title="Activity">
        <EventList events={d.events.slice(0, 50)} />
      </Section>
    </>
  )
}

function Detail({ appKey }: { appKey: string }) {
  const q = useQuery(`app:${appKey}`, () => api.appProfile(appKey), { on: ['findings'] })
  return (
    <Dialog side title={q.data?.app.name ?? 'Application'} onClose={() => go('security')}>
      <State query={q}>{q.data && <Profile d={q.data} />}</State>
    </Dialog>
  )
}

type Tab = 'apps' | 'findings' | 'startup' | 'activity'
const KINDS = ['startup_added', 'startup_removed', 'sensitive_access', 'config_changed', 'connection_opened', 'folder_activity', 'app_installed', 'app_removed', 'app_updated']

export function Security({ params }: { params: URLSearchParams }) {
  const [tab, setTab] = useState<Tab>('apps')
  const [text, setText] = useState('')
  const [running, setRunning] = useState(false)
  const [system, setSystem] = useState(false)
  const apps = useQuery('applications', api.applications, { on: ['inventory', 'findings'], every: 15_000 })
  const findings = useQuery('findings', api.findings, { on: ['findings'], enabled: tab === 'findings' })
  const startup = useQuery('startup', api.startupEntries, { every: 30_000, enabled: tab === 'startup' })
  const events = useQuery('security-events', () => api.events({ kinds: KINDS, limit: 200 }), { on: ['events'], enabled: tab === 'activity' })
  const rows = useMemo(() => {
    const q = text.trim().toLowerCase()
    return (apps.data ?? []).filter((a) => (system || !a.systemComponent) && (!running || a.running) && (!q || [a.name, a.publisher, a.installLocation].some((v) => v?.toLowerCase().includes(q))))
  }, [apps.data, text, running, system])
  const app = params.get('app')
  return (
    <Page
      title="Application Security"
      intro="What installed applications do: how they start, what they connect to and whether they touch sensitive browser files."
      actions={
        <>
          <WindowsSettings page="security">Windows Security</WindowsSettings>
          <WindowsSettings page="privacy">Privacy settings</WindowsSettings>
        </>
      }
    >
      <Card>
        <Tabs
          label="Application Security views"
          value={tab}
          onChange={setTab}
          tabs={[
            ['apps', 'Applications'],
            ['findings', 'Findings'],
            ['startup', 'Startup'],
            ['activity', 'Activity'],
          ]}
        />
        <div className="pt-3">
          {tab === 'apps' && (
            <>
              <div className="mb-3 flex flex-wrap items-center gap-4">
                <SearchBox label="Search applications" value={text} onChange={setText} />
                <Checkbox checked={running} onChange={setRunning}>
                  Running now
                </Checkbox>
                <Checkbox checked={system} onChange={setSystem}>
                  Include runtimes and components
                </Checkbox>
                <ActionButton run={api.refreshInventory}>Refresh</ActionButton>
              </div>
              <State query={apps}>
                <Table label="Applications" columns={APP_COLUMNS} rows={rows} rowKey={(a) => a.key} sort={{ key: 'score', desc: true }} onOpen={(a) => go('security', { app: a.key })} openLabel={(a) => a.name} empty={apps.data?.length ? 'No application matches these filters.' : 'Sentinel is still discovering applications.'} />
              </State>
            </>
          )}
          {tab === 'findings' && (
            <State query={findings}>
              <FindingList findings={(findings.data ?? []).filter((f) => f.module === 'behavior')} empty="Sentinel has not seen unusual application behavior." />
            </State>
          )}
          {tab === 'startup' && (
            <div className="space-y-3">
              <Notice action={<WindowsSettings page="startup">Startup apps in Windows</WindowsSettings>}>Registry entries and Startup folders are listed. Scheduled tasks are not included. Sentinel does not change these entries.</Notice>
              <State query={startup}>
                <Table label="Startup entries" columns={STARTUP_COLUMNS} rows={startup.data ?? []} rowKey={(s) => s.location + s.name + s.command} sort={{ key: 'name', desc: false }} onOpen={(s) => s.appKey && go('security', { app: s.appKey })} openLabel={(s) => s.name} empty="No startup entries were found." />
              </State>
            </div>
          )}
          {tab === 'activity' && (
            <State query={events}>
              <EventList events={events.data ?? []} empty="No application activity has been recorded yet." />
            </State>
          )}
        </div>
      </Card>
      {app && <Detail key={app} appKey={app} />}
    </Page>
  )
}

