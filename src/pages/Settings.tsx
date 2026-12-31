import { useEffect, useRef, useState, type ReactNode } from 'react'
import { sourceText } from './Vulnerabilities'
import { UpdateSettings } from '../components/SentinelUpdate'
import { Reveal } from '../components/shared'
import { Button, Card, Checkbox, Dialog, Facts, Notice, Page, Select, State, Tag } from '../components/ui'
import { api } from '../lib/api'
import { ago, bytes, count, dateTime, percent, words } from '../lib/format'
import { clearCache, useAction, useQuery } from '../lib/hooks'
import { SYSTEM } from '../lib/platform'
import { useApp } from '../lib/settings'
import type { Settings, Severity } from '../lib/types'

function NumberField({ label, unit, value, min, max, onSave, note }: { label: string; unit: string; value: number; min: number; max: number; onSave: (n: number) => void; note?: string }) {
  const [draft, setDraft] = useState<string>()
  const n = Number(draft ?? value)
  const bad = !Number.isFinite(n) || n < min || n > max || draft === ''
  const commit = () => {
    if (draft === undefined || bad) return
    setDraft(undefined)
    if (n !== value) onSave(n)
  }
  return (
    <label className="block text-[13px]">
      <span className="flex flex-wrap items-center gap-2">
        <span className="min-w-52">{label}</span>
        <input
          type="number"
          min={min}
          max={max}
          value={draft ?? value}
          aria-invalid={bad}
          onChange={(e) => setDraft(e.target.value)}
          onBlur={commit}
          onKeyDown={(e) => e.key === 'Enter' && commit()}
          className={`w-24 rounded-md border bg-surface px-2 py-1 tabular-nums ${bad ? 'border-critical' : 'border-line'}`}
        />
        <span className="text-muted">{unit}</span>
      </span>
      {bad && (
        <span role="alert" className="mt-1 block text-xs text-critical">
          Enter a number from {min} to {max}.
        </span>
      )}
      {note && <span className="mt-0.5 block text-xs text-muted">{note}</span>}
    </label>
  )
}

const Option = ({ checked, onChange, title, children, disabled }: { checked: boolean; onChange: (v: boolean) => void; title: string; children?: ReactNode; disabled?: boolean }) => (
  <div>
    <Checkbox checked={checked} onChange={onChange} disabled={disabled}>
      {title}
      {children && <span className="block text-xs text-muted">{children}</span>}
    </Checkbox>
  </div>
)

const LEVELS: [Severity, string][] = [
  ['low', 'Low and above'],
  ['medium', 'Medium and above'],
  ['high', 'High and above'],
  ['critical', 'Critical only'],
]

const ROLE = { program: ['good', 'Recognised'], helper: ['good', 'Helper'], folder: ['plain', 'Folder'], dependency: ['plain', 'Built in'], changed: ['critical', 'Changed'], unverified: ['warning', 'Not confirmed'] } as const

/** Shows what Sentinel counts as itself and why, because these programs are treated differently in findings. */
function OwnParts() {
  const q = useQuery('own', api.ownComponents)
  const d = q.data
  return (
    <Card title="Sentinel itself" note="Sentinel recognises its own parts by their file contents, folder and parent process, never by name alone.">
      <State query={q}>
        {d && (
          <>
            {d.integrity === 'changed' && <Notice tone="error">The running program file is not the one that was started. If you did not just update Sentinel, install it again from its download page.</Notice>}
            <ul>
              {d.components.map((c) => (
                <li key={c.name + c.path} className="border-b border-line/60 py-2 text-[13px] last:border-0">
                  <span className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">{c.name}</span>
                    {c.version && <span className="text-xs text-muted">{c.version}</span>}
                    <Tag tone={ROLE[c.role][0]}>{ROLE[c.role][1]}</Tag>
                  </span>
                  <span className="block text-xs break-all text-muted">{c.path}</span>
                  <span className="block text-xs text-muted">{[c.detail, ...c.evidence].filter(Boolean).join(' ')}</span>
                </li>
              ))}
            </ul>
            <p className="mt-2 text-xs text-muted">
              Running now: {count(d.processes.length)} processes with {percent(d.cpu, 1)} CPU and {bytes(d.mem)} memory together.
            </p>
          </>
        )}
      </State>
    </Card>
  )
}

function Sources() {
  const q = useQuery('data-sources', api.dataSources)
  const d = q.data
  return (
    <Card title="Data from the internet" note="This is the complete list of places Sentinel contacts.">
      <State query={q}>
        {d && (
          <>
            <ul>
              {d.online.map((s) => (
                <li key={s.name} className="border-b border-line/60 py-2 text-[13px] last:border-0">
                  <span className="block font-medium">
                    {s.name} <span className="text-xs font-normal text-muted">{s.host}</span>
                  </span>
                  <span className="block text-xs text-muted">{s.purpose}</span>
                  <span className={`block text-xs ${s.state === 'failed' || s.state === 'failed_since' ? 'text-critical' : 'text-muted'}`}>{sourceText(s)}</span>
                </li>
              ))}
            </ul>
            <p className="mt-2 text-xs text-muted">
              Database: {bytes(d.database.bytes)}, {d.database.intact ? 'intact' : 'damaged'}.
            </p>
          </>
        )}
      </State>
    </Card>
  )
}

/** The user reads the whole file before it is written. */
function Diagnostics() {
  const { busy, error, run } = useAction()
  const [text, setText] = useState<string>()
  const [file, setFile] = useState<string>()
  return (
    <Card title="Diagnostic file" note="Helps when you report a problem with Sentinel. It holds counts and states, no names of programs, files or people. Sentinel never sends it.">
      <Button busy={busy === 'read'} onClick={() => run('read', async () => setText(JSON.stringify(await api.diagnostics(), null, 2)))}>
        Show contents
      </Button>
      {error && <Notice tone="error">{error}</Notice>}
      {text && (
        <Dialog
          title="Diagnostic file"
          onClose={() => setText(undefined)}
          footer={
            <>
              <Button onClick={() => setText(undefined)}>Close</Button>
              {file ? (
                <Reveal path={file} />
              ) : (
                <Button kind="primary" busy={busy === 'save'} onClick={async () => setFile(await run('save', api.exportDiagnostics))}>
                  Save this file
                </Button>
              )}
            </>
          }
        >
          <pre className="font-mono text-xs break-all whitespace-pre-wrap select-text">{text}</pre>
        </Dialog>
      )}
    </Card>
  )
}

export function SettingsPage({ params }: { params: URLSearchParams }) {
  const { settings: s, info, save } = useApp()
  const { busy, error, run } = useAction()
  const [clearing, setClearing] = useState(false)
  const [cleared, setCleared] = useState(false)
  const status = useQuery('status', api.status, { every: 5000 })
  const section = params.get('section')
  const sections = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (section) sections.current?.querySelector(`[data-section="${CSS.escape(section)}"]`)?.scrollIntoView({ block: 'start' })
  }, [section])

  const set = (change: Partial<Settings>) => void run('save', () => save(change))
  const note = (change: Partial<Settings['notifications']>) => set({ notifications: { ...s.notifications, ...change } })
  const limit = (change: Partial<Settings['thresholds']>) => set({ thresholds: { ...s.thresholds, ...change } })
  const n = s.notifications

  return (
    <Page title="Settings" intro="Changes are saved immediately.">
      {error && <Notice tone="error">{error}</Notice>}
      <div ref={sections} className="grid max-w-3xl gap-4">
        <Card title="Appearance">
          <Select
            label="Theme"
            value={s.theme}
            onChange={(theme) => set({ theme })}
            options={[
              ['dark', 'Dark'],
              ['light', 'Light'],
              ['system', `Same as ${SYSTEM}`],
            ]}
          />
        </Card>
        <div data-section="updates">
          <UpdateSettings onChange={(v) => set({ checkForUpdates: v })} />
        </div>
        <div data-section="privacy">
          <Card title="Privacy" note="Everything Sentinel measures stays on this computer. There is no telemetry and no account.">
            <div className="space-y-3">
              <Option title="Allow online lookups" checked={s.onlineLookups} onChange={(v) => set({ onlineLookups: v })}>
                Needed to look for updates of your software, vulnerability data and address owners. A lookup runs only when you press its button, and sends only the product and version, or the address, you ask about.
              </Option>
              <Option title="Look up host names of connections" checked={s.resolveHostnames} onChange={(v) => set({ resolveHostnames: v })}>
                Asks your DNS server for the names of internet addresses in the background.
              </Option>
              <Option title="Show uncertain vulnerability matches" checked={s.includeUncertainMatches} onChange={(v) => set({ includeUncertainMatches: v })}>
                Also tries to match software that Sentinel does not know by its name. Expect wrong matches. They are always labelled as low confidence.
              </Option>
            </div>
          </Card>
        </div>
        <div data-section="notifications">
          <Card title="Notifications">
            <div className="space-y-3">
              <Option title={`Show ${SYSTEM} notifications`} checked={n.desktop} onChange={(v) => note({ desktop: v })}>
                Without this, notifications appear only inside Sentinel.
              </Option>
              <fieldset className="space-y-2">
                <legend className="mb-1 text-xs text-muted">Notify about</legend>
                <Option title="Performance problems" checked={n.performance} onChange={(v) => note({ performance: v })} />
                <Option title="Unusual application behavior" checked={n.behavior} onChange={(v) => note({ behavior: v })} />
                <Option title="Updates and vulnerabilities" checked={n.software} onChange={(v) => note({ software: v })} />
                <Option title="Low storage space" checked={n.storage} onChange={(v) => note({ storage: v })} />
              </fieldset>
              <Select label="Severity" value={n.minSeverity} options={LEVELS} onChange={(minSeverity) => note({ minSeverity })} />
              <p className="text-xs text-muted">Uncertain findings never cause a notification, and the same finding is not repeated within 6 hours.</p>
            </div>
          </Card>
        </div>
        <div data-section="monitoring">
          <Card title="Monitoring" note="Shorter intervals show more detail and use more processor time.">
            <div className="space-y-3">
              <Option title="Watch application behavior" checked={s.monitorBehavior} onChange={(v) => set({ monitorBehavior: v })}>
                Startup entries, security settings, programs in temporary folders and access to browser secrets.
              </Option>
              <Option title="Watch network connections" checked={s.monitorNetwork} onChange={(v) => set({ monitorNetwork: v })} />
              <Option title="Count changes in personal folders" checked={s.watchFolders} onChange={(v) => set({ watchFolders: v })}>
                Documents, Desktop, Pictures and Downloads. File names are not stored.{SYSTEM === 'macOS' && ' macOS asks for your permission for each folder.'}
              </Option>
              <NumberField label="Performance interval" unit="seconds" min={1} max={60} value={s.sampleIntervalMs / 1000} onSave={(v) => set({ sampleIntervalMs: Math.round(v * 1000) })} />
              <NumberField label="Process interval" unit="seconds" min={2} max={120} value={s.processIntervalMs / 1000} onSave={(v) => set({ processIntervalMs: Math.round(v * 1000) })} />
              <NumberField label="Network interval" unit="seconds" min={2} max={300} value={s.networkIntervalMs / 1000} onSave={(v) => set({ networkIntervalMs: Math.round(v * 1000) })} />
              <NumberField label="Behavior interval" unit="seconds" min={15} max={3600} value={s.behaviorIntervalMs / 1000} onSave={(v) => set({ behaviorIntervalMs: Math.round(v * 1000) })} />
              <Option title="Keep running in the notification area when the window is closed" checked={s.closeToTray} onChange={(v) => set({ closeToTray: v })} />
            </div>
          </Card>
        </div>
        <Card title="Limits" note="When a finding appears.">
          <div className="space-y-3">
            <NumberField label="CPU above" unit="%" min={30} max={100} value={s.thresholds.cpuPct} onSave={(v) => limit({ cpuPct: v })} />
            <NumberField label="Memory above" unit="%" min={50} max={99} value={s.thresholds.memPct} onSave={(v) => limit({ memPct: v })} />
            <NumberField label="Disk activity above" unit="%" min={30} max={100} value={s.thresholds.diskPct} onSave={(v) => limit({ diskPct: v })} />
            <NumberField label="For at least" unit="seconds" min={10} max={3600} value={s.thresholds.sustainedSeconds} onSave={(v) => limit({ sustainedSeconds: Math.round(v) })} />
            <NumberField label="Free space below" unit="%" min={1} max={50} value={s.thresholds.storageFreePct} onSave={(v) => limit({ storageFreePct: v })} />
          </div>
        </Card>
        <Card title="Cleanup">
          <div className="space-y-3">
            <NumberField label="Temporary files older than" unit="days" min={1} max={365} value={s.tempMinAgeDays} onSave={(v) => set({ tempMinAgeDays: Math.round(v) })} />
            <NumberField label="Logs older than" unit="days" min={7} max={365} value={s.logMinAgeDays} onSave={(v) => set({ logMinAgeDays: Math.round(v) })} />
            <NumberField label="Quarantine size" unit="GB" min={1} max={500} value={s.quarantineMaxGb} onSave={(v) => set({ quarantineMaxGb: Math.round(v) })} />
            <NumberField label="Suggest emptying after" unit="days" min={1} max={365} value={s.quarantineDays} onSave={(v) => set({ quarantineDays: Math.round(v) })} note="Quarantined files are never removed automatically." />
          </div>
        </Card>
        <Card title="Data">
          <div className="space-y-3">
            <NumberField label="Keep history for" unit="days" min={1} max={365} value={s.retentionDays} onSave={(v) => set({ retentionDays: Math.round(v) })} />
            <NumberField label="Keep at most" unit="events" min={1000} max={500000} value={s.maxEvents} onSave={(v) => set({ maxEvents: Math.round(v) })} />
            <Facts
              items={[
                [
                  'Stored in',
                  <span key="d" className="font-mono text-xs">
                    {info.dataDir}
                  </span>,
                ],
              ]}
            />
            <div className="flex flex-wrap gap-2">
              <Reveal path={info.dataDir} />
              <Button kind="danger" onClick={() => setClearing(true)}>
                Clear history
              </Button>
            </div>
            {cleared && <Notice tone="good">The history was cleared.</Notice>}
          </div>
        </Card>
        <div data-section="sources">
          <Sources />
        </div>
        <Card title="Monitoring status" note="A source that fails does not stop the others.">
          <State query={status}>
            <ul className="space-y-1.5 text-[13px]">
              {Object.entries(status.data?.sources ?? {}).map(([name, x]) => (
                <li key={name} className="flex flex-wrap items-center gap-3">
                  <span className="min-w-52">{words(name)}</span>
                  <Tag tone={x.ok ? 'good' : 'critical'}>{x.ok ? 'Working' : 'Not available'}</Tag>
                  <span className="text-xs text-muted">{x.ok ? ago(x.lastSuccess) : x.lastError}</span>
                </li>
              ))}
            </ul>
          </State>
        </Card>
        <OwnParts />
        <Diagnostics />
        <Card title="How scores work">
          <Facts items={info.methodology.map((m) => [m.title, m.detail] as const)} />
        </Card>
        <Card title="About">
          <Facts
            items={[
              ['Version', info.version],
              ['License', 'MIT'],
              ['Running since', status.data ? dateTime(status.data.started) : null],
              ['Vulnerability data', 'This product uses data from the NVD API but is not endorsed or certified by the NVD.'],
            ]}
          />
        </Card>
      </div>
      {clearing && (
        <Dialog
          title="Clear history?"
          onClose={() => setClearing(false)}
          footer={
            <>
              <Button onClick={() => setClearing(false)}>Cancel</Button>
              <Button
                kind="danger"
                busy={busy === 'clear'}
                onClick={() =>
                  run('clear', async () => {
                    await api.clearHistory()
                    clearCache()
                    setCleared(true)
                    setClearing(false)
                  })
                }
              >
                Clear history
              </Button>
            </>
          }
        >
          <p className="text-[13px]">
            Measurements, events, findings, notifications and downloaded vulnerability data will be deleted and cannot be recovered. Your settings, quarantined files, snapshots and the action history stay, so earlier changes can still be
            undone.
          </p>
        </Dialog>
      )}
    </Page>
  )
}
