import { useMemo, useState } from 'react'
import { SOURCE } from './Security'
import { ActionButton, WebLink, WindowsSettings } from '../components/shared'
import { Table, type Column } from '../components/Table'
import { Button, Card, Checkbox, Dialog, Facts, Notice, Page, SearchBox, Section, Select, SeverityLabel, State, Tabs, Tag } from '../components/ui'
import { api } from '../lib/api'
import { ago, count, dateTime, plural, words } from '../lib/format'
import { go, useAction, useQuery } from '../lib/hooks'
import { useApp } from '../lib/settings'
import type { SoftwareItem, VulnMatch } from '../lib/types'

const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 }
const known = (s: SoftwareItem) => s.critical + s.high + s.medium + s.low

/** Never "safe": only what was checked, and when. */
export function coverageText(s: Pick<SoftwareItem, 'coverage' | 'versionKnown'>): string {
  const c = s.coverage
  if (!c.identified) return 'Not matched to the database'
  if (!s.versionKnown) return 'Version unknown'
  if (!c.checked) return 'Not checked'
  if (c.outdated) return 'Version changed, check again'
  const when = `Checked ${ago(c.lastChecked).toLowerCase()}`
  return c.incomparable ? `${when}, ${plural(c.incomparable, 'record')} could not be compared` : when
}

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

const VULN_COLUMNS: Column<VulnMatch>[] = [
  { key: 'severity', label: 'Severity', value: (v) => RANK[v.cve.severity] * 100 + (v.cve.cvss ?? 0), render: (v) => <SeverityLabel severity={v.cve.severity} /> },
  { key: 'id', label: 'Record', value: (v) => v.cve.id },
  { key: 'app', label: 'Software', value: (v) => v.appName },
  { key: 'score', label: 'CVSS', value: (v) => v.cve.cvss, render: (v) => v.cve.cvss?.toFixed(1) ?? 'Not rated', align: 'right' },
  { key: 'match', label: 'Match confidence', value: (v) => v.confidence, render: (v) => words(v.confidence) },
  { key: 'fixed', label: 'Fixed in', value: (v) => v.fixedIn, render: (v) => v.fixedIn ?? <span className="text-muted">Not stated</span> },
  { key: 'exploited', label: 'Known attacks', value: (v) => (v.cve.knownExploited ? 1 : 0), render: (v) => (v.cve.knownExploited ? <Tag tone="critical">Yes</Tag> : <span className="text-muted">None listed</span>), wide: true },
]

function VulnDialog({ v, onClose }: { v: VulnMatch; onClose: () => void }) {
  return (
    <Dialog title={`${v.cve.id} in ${v.appName}`} onClose={onClose}>
      <Section title="What it is">
        <p className="text-[13px] select-text">{v.cve.description}</p>
      </Section>
      <Section title="Does it apply here?">
        <Facts
          items={[
            ['Installed', v.installed],
            ['Affected versions', v.affected],
            ['Fixed in', v.fixedIn ?? 'The record does not name a fixed version'],
            ['Match confidence', `${words(v.confidence)}. ${v.reason}`],
          ]}
        />
      </Section>
      <Section title="Rating">
        <Facts
          items={[
            ['Severity', <SeverityLabel key="s" severity={v.cve.severity} />],
            ['CVSS', v.cve.cvss != null ? `${v.cve.cvss.toFixed(1)} (version ${v.cve.cvssVersion})` : 'Not rated yet'],
            v.cve.vector && ['Vector', <span key="v" className="font-mono text-xs">{v.cve.vector}</span>],
            ['Known attacks', v.cve.knownExploited ? 'Yes, listed by CISA as used in real attacks' : 'Not listed by CISA'],
            v.cve.requiredAction && ['CISA advice', v.cve.requiredAction],
            ['Published', v.cve.published.slice(0, 10)],
            ['Record changed', v.cve.modified.slice(0, 10)],
            ['Downloaded', dateTime(v.checked)],
          ]}
        />
      </Section>
      <Section title="Sources" note="Opens in your web browser.">
        <ul className="space-y-2">
          {[`https://nvd.nist.gov/vuln/detail/${v.cve.id}`, ...v.cve.references.slice(0, 6)].map((u) => (
            <li key={u} className="flex items-center justify-between gap-3 text-xs">
              <span className="min-w-0 truncate" title={u}>
                {u}
              </span>
              <WebLink url={u}>Open</WebLink>
            </li>
          ))}
        </ul>
      </Section>
    </Dialog>
  )
}

function SoftwareDialog({ s, updatesChecked, vulns, onVuln, onClose }: { s: SoftwareItem; updatesChecked: boolean; vulns: VulnMatch[]; onVuln: (v: VulnMatch) => void; onClose: () => void }) {
  return (
    <Dialog side title={s.name} onClose={onClose}>
      <Section title="Version and support">
        <Facts
          items={[
            ['Installed', s.versionKnown ? s.version : 'Unknown'],
            ['Update', s.update ? `${s.update.available}${s.update.certain ? '' : ' (the installed version is uncertain, so it may already be present)'}` : updatesChecked ? 'None listed by Windows Package Manager' : 'Not checked'],
            ['Support', s.supportNote ?? 'Not known. Sentinel only knows the support dates of a small list of products.'],
            ['Publisher', s.publisher],
            ['Source', SOURCE[s.source]],
            ['Vulnerability check', coverageText(s)],
          ]}
        />
      </Section>
      <Section title="Get the update" note="Sentinel does not download or install updates.">
        <div className="flex flex-wrap items-center gap-2">
          {s.vendorUrl && <WebLink url={s.vendorUrl}>Vendor download page</WebLink>}
          {s.source === 'store' ? <WindowsSettings page="apps">Installed apps</WindowsSettings> : <WindowsSettings page="update">Windows Update</WindowsSettings>}
          <Button onClick={() => go('security', { app: s.key })}>Security profile</Button>
        </div>
        {s.update && (
          <div className="mt-3 text-[13px]">
            <p className="mb-1 text-muted">Or run this command in Windows Terminal:</p>
            <code className="block rounded bg-raised px-3 py-2 font-mono text-xs select-all">winget upgrade --id {s.update.id} --exact</code>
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

export function Software() {
  const { settings, save } = useApp()
  const [tab, setTab] = useState<'software' | 'vulnerabilities'>('software')
  const [text, setText] = useState('')
  const [filter, setFilter] = useState<Filter>('all')
  const [system, setSystem] = useState(false)
  const [item, setItem] = useState<string>()
  const [vuln, setVuln] = useState<VulnMatch>()
  const [done, setDone] = useState<string>()
  const { busy, error, run } = useAction()
  const software = useQuery('software', api.software, { on: ['inventory'] })
  const vulns = useQuery('vulnerabilities', api.vulnerabilities, { on: ['inventory'] })
  const task = useQuery('task', api.task, { on: ['task', 'inventory'] })
  const all = software.data
  const rows = useMemo(() => {
    const q = text.trim().toLowerCase()
    const test: Record<Filter, (s: SoftwareItem) => boolean> = { all: () => true, update: (s) => !!s.update, vulnerable: (s) => known(s) > 0, unsupported: (s) => s.support === 'unsupported', unchecked: (s) => !s.coverage.checked || s.coverage.outdated }
    return (all ?? []).filter((s) => (system || !s.systemComponent || known(s) > 0) && test[filter](s) && (!q || [s.name, s.publisher].some((v) => v?.toLowerCase().includes(q))))
  }, [all, text, filter, system])
  const matches = useMemo(() => (vulns.data?.matches ?? []).filter((v) => !text.trim() || [v.cve.id, v.appName, v.cve.description].some((x) => x.toLowerCase().includes(text.trim().toLowerCase()))), [vulns.data, text])
  const cols = useMemo(() => columns(!!vulns.data?.lastUpdateCheck), [vulns.data?.lastUpdateCheck])
  const selected = all?.find((s) => s.key === item)
  const matchable = (all ?? []).filter((s) => s.coverage.identified && s.versionKnown).length
  const t = task.data

  const updates = () =>
    run('updates', async () => {
      const n = await api.checkUpdates()
      setDone(n ? `Windows Package Manager lists ${plural(n, 'update')}.` : 'Windows Package Manager lists no updates.')
    })
  const download = () =>
    run('vulns', async () => {
      const r = await api.updateVulnerabilities()
      setDone(`Vulnerability records updated for ${r.done} of ${plural(r.total, 'application')}.${r.errors.length ? ` Not updated: ${r.errors.join('; ')}` : ''}`)
    })

  return (
    <Page
      title="Software & Vulnerabilities"
      intro="Installed versions, available updates and published security problems that match them."
      actions={
        settings.onlineLookups && (
          <>
            <Button busy={busy === 'updates'} disabled={!!busy || t?.running} onClick={updates}>
              Check for updates
            </Button>
            <Button kind="primary" busy={busy === 'vulns'} disabled={!!busy || t?.running} onClick={download}>
              Update vulnerability data
            </Button>
          </>
        )
      }
    >
      {!settings.onlineLookups && (
        <Notice action={<ActionButton run={() => save({ onlineLookups: true })}>Turn on</ActionButton>}>
          Online lookups are turned off, so updates and vulnerabilities cannot be checked. When you start a check, Sentinel sends product names and versions to the NIST vulnerability database and asks Windows Package Manager for updates. Nothing is sent on its own.
        </Notice>
      )}
      {t?.running && (
        <Notice>
          Checking {t.current} ({t.done} of {t.total}). The public database allows only a few requests per minute, so a full check takes several minutes. You can keep using Sentinel.
        </Notice>
      )}
      {error && <Notice tone="error">{error}</Notice>}
      {done && !busy && <Notice tone="good">{done}</Notice>}
      <Card>
        <Tabs
          label="Software views"
          value={tab}
          onChange={setTab}
          tabs={[
            ['software', 'Installed software'],
            ['vulnerabilities', `Vulnerabilities${vulns.data ? ` (${count(vulns.data.matches.length)})` : ''}`],
          ]}
        />
        <p className="py-3 text-xs text-muted">
          Vulnerability data: {vulns.data?.lastUpdate ? `last updated ${dateTime(vulns.data.lastUpdate)}` : 'never downloaded'}. Update list: {vulns.data?.lastUpdateCheck ? `last checked ${dateTime(vulns.data.lastUpdateCheck)}` : 'never checked'}. {all && `${matchable} of ${plural(all.length, 'program')} can be matched to the database; the others are not covered.`}
        </p>
        <div className="mb-3 flex flex-wrap items-center gap-3">
          <SearchBox label={tab === 'software' ? 'Search software' : 'Search vulnerabilities'} value={text} onChange={setText} />
          {tab === 'software' && (
            <>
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
            </>
          )}
        </div>
        {tab === 'software' ? (
          <State query={software}>
            <Table label="Installed software" columns={cols} rows={rows} rowKey={(s) => s.key} sort={{ key: 'vulns', desc: true }} onOpen={(s) => setItem(s.key)} openLabel={(s) => s.name} empty={all?.length ? 'No software matches these filters.' : 'Sentinel is still discovering software.'} />
          </State>
        ) : (
          <State query={vulns}>
            <Table label="Vulnerabilities" columns={VULN_COLUMNS} rows={matches} rowKey={(v) => v.cve.id + v.appKey} sort={{ key: 'severity', desc: true }} onOpen={setVuln} openLabel={(v) => `${v.cve.id} in ${v.appName}`} empty={vulns.data?.lastUpdate ? 'No published record matches the installed versions that were checked.' : 'No vulnerability data has been downloaded, so nothing can be said about vulnerabilities yet.'} />
          </State>
        )}
      </Card>
      {selected && !vuln && <SoftwareDialog s={selected} updatesChecked={!!vulns.data?.lastUpdateCheck} vulns={(vulns.data?.matches ?? []).filter((v) => v.appKey === selected.key)} onVuln={setVuln} onClose={() => setItem(undefined)} />}
      {vuln && <VulnDialog v={vuln} onClose={() => setVuln(undefined)} />}
    </Page>
  )
}
