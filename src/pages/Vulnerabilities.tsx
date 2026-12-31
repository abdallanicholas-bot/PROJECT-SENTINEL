import { useMemo, useState } from 'react'
import { ActionButton, WebLink } from '../components/shared'
import { Table, type Column } from '../components/Table'
import { Button, Card, Dialog, Facts, Notice, Page, SearchBox, Section, Select, SeverityLabel, State, Tabs, Tag } from '../components/ui'
import { api } from '../lib/api'
import { ago, count, dateTime, plural, words } from '../lib/format'
import { go, useAction, useQuery } from '../lib/hooks'
import { useApp } from '../lib/settings'
import { WINDOWS } from '../lib/platform'
import type { DataSource, SoftwareItem, TaskState, Vulnerabilities as Data, VulnMatch } from '../lib/types'

const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 }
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

export const VULN_COLUMNS: Column<VulnMatch>[] = [
  { key: 'severity', label: 'Severity', value: (v) => RANK[v.cve.severity] * 100 + (v.cve.cvss ?? 0), render: (v) => <SeverityLabel severity={v.cve.severity} /> },
  { key: 'id', label: 'Record', value: (v) => v.cve.id },
  { key: 'app', label: 'Software', value: (v) => v.appName },
  { key: 'score', label: 'CVSS', value: (v) => v.cve.cvss, render: (v) => v.cve.cvss?.toFixed(1) ?? 'Not rated', align: 'right' },
  { key: 'match', label: 'Match confidence', value: (v) => v.confidence, render: (v) => words(v.confidence) },
  { key: 'fixed', label: 'Fixed in', value: (v) => v.fixedIn, render: (v) => v.fixedIn ?? <span className="text-muted">Not stated</span> },
  { key: 'exploited', label: 'Known attacks', value: (v) => (v.cve.knownExploited ? 1 : 0), render: (v) => (v.cve.knownExploited ? <Tag tone="critical">Yes</Tag> : <span className="text-muted">None listed</span>), wide: true },
]

export function VulnDialog({ v, exploited, onClose }: { v: VulnMatch; exploited?: { added: string; due: string; ransomware: boolean }; onClose: () => void }) {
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
            v.cve.vector && [
              'Vector',
              <span key="v" className="font-mono text-xs">
                {v.cve.vector}
              </span>,
            ],
            ['Known attacks', v.cve.knownExploited ? 'Yes, listed by CISA as used in real attacks' : 'Not listed by CISA'],
            v.cve.requiredAction && ['CISA advice', v.cve.requiredAction],
            exploited && ['Added by CISA', `${exploited.added}. US authorities must fix it by ${exploited.due}.${exploited.ransomware ? ' Used in ransomware attacks.' : ''}`],
            ['Published', v.cve.published.slice(0, 10)],
            ['Record changed', v.cve.modified.slice(0, 10)],
            ['Downloaded', dateTime(v.checked)],
            ['Source', 'National Vulnerability Database (NVD)'],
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

/** Asked before the first request to anyone outside this computer. */
export function LookupNotice() {
  const { settings, save } = useApp()
  if (settings.onlineLookups) return null
  return (
    <Notice action={<ActionButton run={() => save({ onlineLookups: true })}>Turn on</ActionButton>}>
      Online lookups are turned off, so updates and vulnerabilities cannot be checked. When you start a check, Sentinel sends product names and versions to the NIST vulnerability database{WINDOWS ? ', downloads the list of known attacks from CISA and asks Windows Package Manager for updates' : ' and downloads the list of known attacks from CISA'}. Nothing is sent on its own.
    </Notice>
  )
}

export const TaskNotice = ({ t }: { t: TaskState | undefined }) =>
  t?.running ? (
    <Notice>
      Checking {t.current} ({t.done} of {t.total}). The public database allows only a few requests per minute, so a full check takes several minutes. You can keep using Sentinel.
    </Notice>
  ) : null

export function sourceText(s: DataSource): string {
  const when = s.lastSuccess ? `last complete ${ago(s.lastSuccess).toLowerCase()}` : 'never downloaded'
  const tried = s.lastAttempt && s.lastAttempt !== s.lastSuccess ? `, last tried ${ago(s.lastAttempt).toLowerCase()}` : ''
  const text = { never: 'Not used yet.', current: `Up to date, ${when}.`, stale: `Out of date, ${when}${tried}.`, failed: `Failed, ${when}${tried}.`, failed_since: `The last try failed. Older data is used, ${when}${tried}.` }[s.state]
  return [text, s.entries != null && `${count(s.entries)} entries.`, s.error, s.note].filter(Boolean).join(' ')
}

type Row = Data['coverage'][number]
const STATE = { covered: ['good', 'Covered'], not_covered: ['plain', 'Not covered'], unknown: ['warning', 'Unknown'] } as const
const why = (c: Row) =>
  c.state === 'covered'
    ? `${plural(c.matches, 'match', 'matches')}, checked ${ago(c.lastChecked).toLowerCase()}`
    : c.state === 'not_covered'
      ? 'Sentinel cannot match it to the database with confidence.'
      : c.incomparable
        ? `${plural(c.incomparable, 'record')} could not be compared with this version.`
        : c.version
          ? 'It has not been checked, or the last check is too old.'
          : 'The installed version is not known.'

const COVERAGE: Column<Row>[] = [
  { key: 'name', label: 'Software', value: (c) => c.name },
  { key: 'version', label: 'Version', value: (c) => c.version?.split(' @')[0], render: (c) => c.version?.split(' @')[0] ?? <span className="text-muted">Unknown</span> },
  { key: 'state', label: 'Coverage', value: (c) => STATE[c.state][1], render: (c) => <Tag tone={STATE[c.state][0]}>{STATE[c.state][1]}</Tag> },
  { key: 'why', label: 'Meaning', long: true, value: why, wide: true },
]

const STALE = 7 * 86_400_000

export function Vulnerabilities() {
  const { settings } = useApp()
  const [tab, setTab] = useState<'matches' | 'coverage'>('matches')
  const [text, setText] = useState('')
  const [show, setShow] = useState('all')
  const [state, setState] = useState<'all' | Row['state']>('all')
  const [open, setOpen] = useState<VulnMatch>()
  const [done, setDone] = useState<string>()
  const { busy, error, run } = useAction()
  const q = useQuery('vulnerabilities', api.vulnerabilities, { on: ['inventory'] })
  const task = useQuery('task', api.task, { on: ['task', 'inventory'] })
  const sources = useQuery('data-sources', api.dataSources, { on: ['inventory'] })
  const d = q.data
  const t = text.trim().toLowerCase()
  const matches = useMemo(
    () =>
      (d?.matches ?? []).filter(
        (v) =>
          (show === 'all' || (show === 'attacks' ? v.cve.knownExploited : show === 'serious' ? RANK[v.cve.severity] >= 3 : v.confidence === 'high')) &&
          (!t || [v.cve.id, v.appName, v.cve.description].some((x) => x.toLowerCase().includes(t))),
      ),
    [d, t, show],
  )
  const coverage = (d?.coverage ?? []).filter((c) => (state === 'all' || c.state === state) && (!t || c.name.toLowerCase().includes(t)))
  const total = (s: Row['state']) => d?.coverage.filter((c) => c.state === s).length ?? 0
  const [now] = useState(Date.now)
  const old = !!d?.lastUpdate && now - d.lastUpdate > STALE
  const download = () =>
    run('vulns', async () => {
      const r = await api.updateVulnerabilities()
      setDone(`Vulnerability records updated for ${r.done} of ${plural(r.total, 'application')}.${r.errors.length ? ` Not updated: ${r.errors.join('; ')}` : ''}`)
    })
  return (
    <Page
      title="Vulnerabilities"
      intro="Published security problems that match the versions installed here. No match never means that a program is safe."
      actions={
        settings.onlineLookups && (
          <Button kind="primary" busy={!!busy} disabled={!!busy || task.data?.running} onClick={download}>
            Update vulnerability data
          </Button>
        )
      }
    >
      <LookupNotice />
      <TaskNotice t={task.data} />
      {old && <Notice tone="warning">This data is out of date: it was last updated {ago(d.lastUpdate).toLowerCase()}. Newer problems are missing.</Notice>}
      {error && <Notice tone="error">{error}</Notice>}
      {done && !busy && <Notice tone="good">{done}</Notice>}
      <Card title="Where the data comes from">
        <ul className="space-y-1.5 text-[13px]">
          {sources.data?.online
            .filter((s) => /vulnerab|exploited|CISA|NVD/i.test(s.name + s.purpose))
            .map((s) => (
              <li key={s.name}>
                <span className="font-medium">{s.name}</span> <span className="text-muted">{sourceText(s)}</span>
              </li>
            ))}
        </ul>
        {d && (
          <p className="mt-3 text-xs text-muted">
            {count(total('covered'))} covered, {count(total('not_covered'))} not covered, {count(total('unknown'))} unknown.
          </p>
        )}
      </Card>
      <Card>
        <Tabs
          label="Vulnerability views"
          value={tab}
          onChange={setTab}
          tabs={[
            ['matches', `Matches${d ? ` (${count(d.matches.length)})` : ''}`],
            ['coverage', 'Coverage'],
          ]}
        />
        <div className="flex flex-wrap items-center gap-3 py-3">
          <SearchBox label={tab === 'matches' ? 'Search vulnerabilities' : 'Search software'} value={text} onChange={setText} />
          {tab === 'matches' ? (
            <Select
              label="Show"
              value={show}
              onChange={setShow}
              options={[
                ['all', 'All matches'],
                ['attacks', 'Used in attacks'],
                ['serious', 'High and critical'],
                ['certain', 'High match confidence'],
              ]}
            />
          ) : (
            <Select label="Coverage" value={state} onChange={setState} options={[['all', 'All'], ...(Object.entries(STATE) as [Row['state'], readonly [string, string]][]).map(([k, v]) => [k, v[1]] as const)]} />
          )}
        </div>
        <State query={q}>
          {tab === 'matches' ? (
            <Table
              label="Vulnerabilities"
              columns={VULN_COLUMNS}
              rows={matches}
              rowKey={(v) => v.cve.id + v.appKey}
              sort={{ key: 'severity', desc: true }}
              onOpen={setOpen}
              openLabel={(v) => `${v.cve.id} in ${v.appName}`}
              empty={
                d?.matches.length
                  ? 'No record matches these filters.'
                  : d?.lastUpdate
                    ? 'No published record matches the installed versions that were checked.'
                    : 'No vulnerability data has been downloaded, so nothing can be said about vulnerabilities yet.'
              }
            />
          ) : (
            <Table
              label="Coverage"
              columns={COVERAGE}
              rows={coverage}
              rowKey={(c) => c.key}
              sort={{ key: 'name', desc: false }}
              onOpen={(c) => go('software', { app: c.key })}
              openLabel={(c) => c.name}
              empty="No software matches these filters."
            />
          )}
        </State>
      </Card>
      {open && <VulnDialog v={open} exploited={d?.exploited[open.cve.id]} onClose={() => setOpen(undefined)} />}
    </Page>
  )
}
