import { useMemo, useState } from 'react'
import { SOURCE } from './Security'
import { ActionHistory } from './ActionCenter'
import { coverageText, LookupNotice, TaskNotice, VULN_COLUMNS, VulnDialog } from './Vulnerabilities'
import { RecordDialog } from '../components/ActionDialog'
import { WebLink, SystemSettings } from '../components/shared'
import { Table, type Column } from '../components/Table'
import { Button, Card, Checkbox, Dialog, Facts, Notice, Page, SearchBox, Section, Select, State, Tabs, Tag } from '../components/ui'
import { useActions } from '../lib/actions'
import { api } from '../lib/api'
import { bytes, dateTime, plural } from '../lib/format'
import { go, useAction, useQuery } from '../lib/hooks'
import { PACKAGES, WINDOWS } from '../lib/platform'
import { useApp } from '../lib/settings'
import type { ActionRecord, Change, SoftwareItem, VulnMatch } from '../lib/types'

const known = (s: SoftwareItem) => s.critical + s.high + s.medium + s.low

const columns = (updatesChecked: boolean): Column<SoftwareItem>[] => [
  { key: 'name', label: 'Software', value: (s) => s.name },
  { key: 'version', label: 'Version', value: (s) => s.version, render: (s) => (s.versionKnown ? s.version?.split(' @')[0] : <span className="text-muted">Unknown</span>) },
  { key: 'update', label: 'Update', value: (s) => s.update?.available, render: (s) => (s.update ? <Tag tone="accent">{s.update.available}</Tag> : <span className="text-muted">{updatesChecked ? 'None listed' : 'Not checked'}</span>) },
  {
    key: 'vulns',
    label: 'Known vulnerabilities',
    align: 'right',
    value: (s) => s.critical * 1e6 + s.high * 1e4 + s.medium * 100 + s.low,
    render: (s) => (known(s) ? <span>{[s.critical && `${s.critical} critical`, s.high && `${s.high} high`, s.medium && `${s.medium} medium`, s.low && `${s.low} low`].filter(Boolean).join(', ')}</span> : <span className="text-muted">{!s.coverage.checked ? 'Unknown' : s.coverage.incomparable ? 'Unclear' : 'None found'}</span>),
  },
  { key: 'coverage', label: 'Vulnerability check', value: coverageText, render: (s) => <span className="text-muted">{coverageText(s)}</span>, wide: true },
  { key: 'publisher', label: 'Publisher', value: (s) => s.publisher, wide: true },
]

const CHANGES: Column<Change>[] = [
  { key: 'when', label: 'When', value: (c) => c.ts, render: (c) => dateTime(c.ts) },
  { key: 'item', label: 'Software', value: (c) => c.item },
  { key: 'detail', label: 'Change', long: true, value: (c) => c.detail },
]

function SoftwareDialog({ s, updatesChecked, vulns, onVuln, onClose }: { s: SoftwareItem; updatesChecked: boolean; vulns: VulnMatch[]; onVuln: (v: VulnMatch) => void; onClose: () => void }) {
  const { start } = useActions()
  const removable = WINDOWS && (s.source === 'desktop' || s.source === 'store') && !s.key.startsWith('own:')
  return (
    <Dialog side title={s.name} onClose={onClose}>
      <Section title="Version and support">
        <Facts
          items={[
            ['Installed', s.versionKnown ? s.version : 'Unknown'],
            ['Update', s.update ? `${s.update.available}${s.update.certain ? '' : ' (the installed version is uncertain, so it may already be present)'}` : updatesChecked ? `None listed by ${PACKAGES.replace('Your', 'your')}` : 'Not checked'],
            ['Support', s.supportNote ?? 'Not known. Sentinel only knows the support dates of a small list of products.'],
            ['Publisher', s.publisher],
            ['Source', SOURCE[s.source]],
            ['Installed on', s.installDate],
            ['Size', s.size ? bytes(s.size) : null],
            ['Folder', s.installLocation && <span key="f" className="font-mono text-xs">{s.installLocation}</span>],
            ['Vulnerability check', coverageText(s)],
          ]}
        />
      </Section>
      <Section title={WINDOWS ? 'Update and remove' : 'Update'} note={WINDOWS ? "Sentinel uses Windows Package Manager and the program's own uninstaller. You see and confirm every step first." : 'Sentinel shows updates here but does not install them.'}>
        <div className="flex flex-wrap items-center gap-2">
          {WINDOWS && s.update && (
            <Button kind="primary" onClick={() => start({ action: 'software.update', appKey: s.key, version: s.update!.available })}>
              Update to {s.update.available}
            </Button>
          )}
          {removable && <Button onClick={() => start({ action: 'software.uninstall', appKey: s.key })}>Uninstall</Button>}
          {s.vendorUrl && <WebLink url={s.vendorUrl}>Vendor download page</WebLink>}
          {s.source === 'store' ? <SystemSettings page="apps">Installed apps</SystemSettings> : <SystemSettings page="update">Windows Update</SystemSettings>}
          <Button onClick={() => go('security', { app: s.key })}>Security profile</Button>
        </div>
        {s.update && (
          <div className="mt-3 text-[13px]">
            <p className="mb-1 text-muted">{WINDOWS ? 'Or do it yourself in Windows Terminal:' : 'To update it, enter this in a terminal:'}</p>
            <code className="block rounded bg-raised px-3 py-2 font-mono text-xs select-all">{WINDOWS ? `winget upgrade --id ${s.update.id} --exact` : s.source === 'homebrew' ? `brew upgrade ${s.update.id}` : `sudo apt install --only-upgrade ${s.update.id}`}</code>
          </div>
        )}
      </Section>
      <Section title="Vulnerabilities">
        <Table label={`Vulnerabilities in ${s.name}`} columns={VULN_COLUMNS.filter((c) => c.key !== 'app')} rows={vulns} rowKey={(v) => v.cve.id} sort={{ key: 'severity', desc: true }} onOpen={onVuln} openLabel={(v) => v.cve.id} empty={s.coverage.incomparable ? `No match was found, but ${plural(s.coverage.incomparable, 'published record')} could not be compared with this version, for example because the affected versions are given as dates.` : s.coverage.checked ? 'No published record matches this version. Some records do not name the affected products yet, so Sentinel cannot find those.' : 'This software has not been checked, so its vulnerabilities are not known.'} />
      </Section>
    </Dialog>
  )
}

type Filter = 'all' | 'update' | 'vulnerable' | 'unsupported' | 'unchecked'

export function Software({ params }: { params: URLSearchParams }) {
  const { settings } = useApp()
  const [tab, setTab] = useState<'software' | 'history'>('software')
  const [text, setText] = useState('')
  const [filter, setFilter] = useState<Filter>('all')
  const [system, setSystem] = useState(false)
  const [vuln, setVuln] = useState<VulnMatch>()
  const [record, setRecord] = useState<ActionRecord>()
  const [done, setDone] = useState<string>()
  const { busy, error, run } = useAction()
  const software = useQuery('software', api.software, { on: ['inventory'] })
  const vulns = useQuery('vulnerabilities', api.vulnerabilities, { on: ['inventory'] })
  const task = useQuery('task', api.task, { on: ['task', 'inventory'] })
  const changes = useQuery('software-history', api.softwareHistory, { on: ['inventory', 'actions'], enabled: tab === 'history' })
  const actions = useQuery('history', api.actionHistory, { on: ['actions'], enabled: tab === 'history' })
  const all = software.data
  const rows = useMemo(() => {
    const q = text.trim().toLowerCase()
    const test: Record<Filter, (s: SoftwareItem) => boolean> = { all: () => true, update: (s) => !!s.update, vulnerable: (s) => known(s) > 0, unsupported: (s) => s.support === 'unsupported', unchecked: (s) => !s.coverage.checked || s.coverage.outdated }
    return (all ?? []).filter((s) => (system || !s.systemComponent || known(s) > 0) && test[filter](s) && (!q || [s.name, s.publisher].some((v) => v?.toLowerCase().includes(q))))
  }, [all, text, filter, system])
  const checked = vulns.data?.lastUpdateCheck
  const cols = useMemo(() => columns(!!checked), [checked])
  const selected = all?.find((s) => s.key === params.get('app'))
  const t = task.data
  const updates = () =>
    run('updates', async () => {
      const n = await api.checkUpdates()
      setDone(`${PACKAGES} lists ${n ? plural(n, 'update') : 'no updates'}.`)
    })

  return (
    <Page
      title="Software Management"
      intro="What is installed, which updates exist and what changed."
      actions={
        settings.onlineLookups && (
          <Button kind="primary" busy={busy === 'updates'} disabled={!!busy || t?.running} onClick={updates}>
            Check for updates
          </Button>
        )
      }
    >
      <LookupNotice />
      <TaskNotice t={t} />
      {error && <Notice tone="error">{error}</Notice>}
      {done && !busy && <Notice tone="good">{done}</Notice>}
      <Card>
        <Tabs
          label="Software views"
          value={tab}
          onChange={setTab}
          tabs={[
            ['software', 'Installed software'],
            ['history', 'History'],
          ]}
        />
        {tab === 'software' ? (
          <>
            <p className="py-3 text-xs text-muted">Update list: {checked ? `last checked ${dateTime(checked)}` : 'never checked'}. Programs that {PACKAGES.replace('Your', 'your')} does not know can have updates that are not listed here.</p>
            <div className="mb-3 flex flex-wrap items-center gap-3">
              <SearchBox label="Search software" value={text} onChange={setText} />
              <Select
                label="Show"
                value={filter}
                onChange={setFilter}
                options={[
                  ['all', 'All software'],
                  ['update', 'Update available'],
                  ['vulnerable', 'Known vulnerabilities'],
                  ['unsupported', 'No longer supported'],
                  ['unchecked', 'Not checked'],
                ]}
              />
              <Checkbox checked={system} onChange={setSystem}>
                Include runtimes and components
              </Checkbox>
            </div>
            <State query={software}>
              <Table label="Installed software" columns={cols} rows={rows} rowKey={(s) => s.key} sort={{ key: 'vulns', desc: true }} onOpen={(s) => go('software', { app: s.key })} openLabel={(s) => s.name} empty={all?.length ? 'No software matches these filters.' : 'Sentinel is still discovering software.'} />
            </State>
          </>
        ) : (
          <>
            <Section title="Updates and removals with Sentinel">
              <State query={actions}>
                <ActionHistory actions={(actions.data ?? []).filter((a) => a.category === 'software')} onOpen={setRecord} empty="You have not updated or removed anything with Sentinel yet." />
              </State>
            </Section>
            <Section title="All changes" note="Installed, updated and removed software, whoever did it, while Sentinel was watching.">
              <State query={changes}>
                <Table label="Software changes" columns={CHANGES} rows={changes.data ?? []} rowKey={(c) => `${c.ts}${c.item}${c.detail}`} sort={{ key: 'when', desc: true }} empty="No change has been seen yet." page={50} />
              </State>
            </Section>
          </>
        )}
      </Card>
      {selected && !vuln && <SoftwareDialog s={selected} updatesChecked={!!checked} vulns={(vulns.data?.matches ?? []).filter((v) => v.appKey === selected.key)} onVuln={setVuln} onClose={() => go('software')} />}
      {vuln && <VulnDialog v={vuln} exploited={vulns.data?.exploited[vuln.cve.id]} onClose={() => setVuln(undefined)} />}
      {record && <RecordDialog a={record} onClose={() => setRecord(undefined)} />}
    </Page>
  )
}
