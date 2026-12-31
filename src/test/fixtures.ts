// Synthetic answers for interface tests. The application itself never loads this file.
import type * as T from '../lib/types'

export const NOW = Date.now()
const HOUR = 3_600_000
const GB = 1024 ** 3
const MB = 1024 ** 2

export const sample = (ts: number, cpu = 23): T.SystemSample => ({ ts, cpu, cores: [cpu, 5, 40, 12], memTotal: 16 * GB, memUsed: 9 * GB, memAvailable: 7 * GB, commitUsed: 12 * GB, commitLimit: 20 * GB, diskReadBps: 2 * MB, diskWriteBps: 1 * MB, diskActive: 14, netRxBps: 300_000, netTxBps: 40_000, gpu: 8, processCount: 5, uptimeS: 90_000 })

const process = (pid: number, ppid: number | null, name: string, more: Partial<T.ProcessInfo> = {}): T.ProcessInfo => ({ pid, ppid, name, exe: `C:\\Program Files\\Example\\${name}`, appKey: `desktop:${name}`, appName: name, publisher: 'Example Corp', cpu: 0, mem: 50 * MB, diskReadBps: 0, diskWriteBps: 0, connections: 0, startTime: NOW / 1000 - 7200, status: 'Running', services: [], ...more })

const application = (key: string, name: string, more: Partial<T.Application> = {}): T.Application => ({ key, name, publisher: 'Example Corp', version: '1.0', installLocation: `C:\\Program Files\\${name}`, installDate: '2025-03-01', source: 'desktop', executables: [], startup: [], services: [], signature: null, size: 100 * MB, notes: [], systemComponent: false, ...more })

const finding = (id: string, module: T.Module, title: string, severity: T.Severity, more: Partial<T.Finding> = {}): T.Finding => ({ id, module, kind: 'test', title, what: `${title} was measured.`, why: 'It matters for this test.', evidence: ['Evidence line'], severity, confidence: 'high', basis: 'observed', impact: 0.8, score: 60, scoreParts: [{ label: 'Severity', value: 60 }], class: 'requires_attention', nextSteps: ['Take the first step.'], appKey: null, appName: null, firstSeen: NOW - HOUR, lastSeen: NOW, status: 'open', ...more })

const zip = application('desktop:7-zip', '7-Zip', { publisher: 'Igor Pavlov', version: '23.01' })
const editor = application('desktop:editor', 'Text Editor', { startup: ['Editor (Current user Run key)'] })
const runtime = application('desktop:runtime', 'Example Runtime', { systemComponent: true })

const findings: T.Finding[] = [
  finding('vuln:desktop:7-zip', 'software', '7-Zip has a known vulnerability', 'high', { appKey: zip.key, appName: zip.name }),
  finding('behavior:startup:x', 'behavior', 'Helper was added to startup', 'medium', { appKey: editor.key, appName: editor.name, class: 'recommended', score: 40, basis: 'inferred', confidence: 'medium' }),
  finding('perf:cpu', 'performance', 'CPU use is high', 'medium', { class: 'recommended', score: 38 }),
  finding('storage:low:C:\\', 'storage', 'Drive C: was almost full', 'low', { status: 'resolved', class: 'informational', score: 10 }),
]

const event = (id: number, kind: string, title: string): T.SentinelEvent => ({ id, ts: NOW - id * 60_000, kind, severity: 'info', appKey: null, pid: null, title, detail: 'Synthetic event.' })
const events = [event(1, 'process_started', 'editor.exe started'), event(2, 'startup_added', 'Helper was added to startup'), event(3, 'cpu_spike', 'CPU use peaked')]

const connection = (proc: string, more: Partial<T.Connection>): T.Connection => ({ pid: 30, process: proc, appKey: editor.key, protocol: 'TCP', localAddr: '192.168.1.5', localPort: 50123, remoteAddr: '93.184.216.34', remotePort: 443, state: 'Established', scope: 'internet', hostname: null, firstSeen: NOW - HOUR, lastSeen: NOW, active: true, ...more })

const match: T.VulnMatch = {
  cve: { id: 'CVE-2099-0001', description: 'Synthetic test record.', severity: 'high', cvss: 7.8, cvssVersion: '3.1', vector: 'CVSS:3.1/AV:L', published: '2099-01-01', modified: '2099-01-02', references: ['https://example.test/advisory'], knownExploited: true, requiredAction: null },
  appKey: zip.key,
  appName: zip.name,
  installed: '23.01',
  confidence: 'high',
  reason: 'Name and publisher match.',
  fixedIn: '24.07',
  affected: 'before 24.07',
  checked: NOW - HOUR,
}

const software = (a: T.Application, more: Partial<T.SoftwareItem> = {}): T.SoftwareItem => ({ ...a, update: null, coverage: { checked: false, outdated: false, lastChecked: null, identified: false, confidence: null, incomparable: 0 }, critical: 0, high: 0, medium: 0, low: 0, unverified: 0, knownExploited: 0, support: 'unknown', supportNote: null, vendorUrl: null, versionKnown: true, running: false, ...more })

const rule = (id: string, title: string, more: Partial<T.Candidate> = {}): T.Candidate => ({ id, app: 'Example Browser', category: 'cache', title, root: `C:\\Users\\test\\AppData\\Local\\${id}`, reason: 'Copies that can be created again.', consequence: 'The first start may be slower.', risk: 'info', minAgeDays: 0, files: 12, size: 300 * MB, reversible: true, blockedBy: null, unreadable: 0, ...more })

const dir = (path: string, size: number, children: T.DirNode[] = []): T.DirNode => ({ name: path.split('\\').pop()!, path, size, files: 10, children, other: size - children.reduce((a, c) => a + c.size, 0) })

export const settings: T.Settings = {
  theme: 'dark',
  sampleIntervalMs: 2000,
  processIntervalMs: 4000,
  networkIntervalMs: 6000,
  behaviorIntervalMs: 60_000,
  retentionDays: 14,
  maxEvents: 50_000,
  monitorBehavior: true,
  monitorNetwork: true,
  watchFolders: true,
  onlineLookups: false,
  resolveHostnames: false,
  checkForUpdates: true,
  includeUncertainMatches: false,
  notifications: { desktop: true, performance: true, behavior: true, software: true, storage: true, minSeverity: 'medium' },
  quarantineDays: 30,
  quarantineMaxGb: 10,
  tempMinAgeDays: 7,
  logMinAgeDays: 30,
  closeToTray: false,
  overviewCards: ['resources', 'charts', 'recommendations', 'security', 'storage', 'events'],
  thresholds: { cpuPct: 85, memPct: 88, diskPct: 90, sustainedSeconds: 60, storageFreePct: 10 },
}

const volume: T.Volume = { mount: 'C:\\', label: 'System', fs: 'NTFS', total: 500 * GB, free: 120 * GB }
const samples = Array.from({ length: 40 }, (_, i) => sample(NOW - (40 - i) * 2000, 20 + (i % 10)))
const processes = [
  process(10, null, 'explorer.exe', { cpu: 1.5, mem: 200 * MB }),
  process(20, 10, 'editor.exe', { cpu: 12.5, mem: 900 * MB, connections: 2 }),
  process(21, 20, 'editor-helper.exe', { cpu: 0.2, mem: 80 * MB }),
  process(30, null, 'svchost.exe', { services: ['Windows Update'], publisher: 'Microsoft Corporation' }),
  process(4, null, 'System', { exe: null, publisher: null }),
]
const restored: T.CleanupResult = { id: 'r', ts: NOW, action: 'restore', files: 1, size: 5 * MB, apps: ['Example Browser'], skipped: [], skippedCount: 0 }

const update: T.ActionRequest = { action: 'software.update', appKey: 'desktop:7-zip', version: '24.09' }
const definition: T.ActionDef = { id: 'software.update', name: 'Update software', description: 'Installs a newer version.', category: 'software', risk: 'moderate', administrator: 'sometimes', reversible: false, rollback: 'The older version is not kept.', verification: 'Sentinel reads the installed version again.' }
export const action: T.ActionRecord = { id: 'a1', action: 'startup.set', name: 'Stop Helper at startup', category: 'startup', risk: 'low', status: 'completed', target: 'Helper', appKey: editor.key, findingId: null, created: NOW - HOUR, approved: NOW - HOUR, started: NOW - HOUR, finished: NOW - HOUR, confirmation: 'Confirmed.', administrator: false, result: 'Done.', verified: true, verification: 'Windows now lists Helper as off.', error: null, undo: {}, undoNote: 'It can be turned on again.', reverses: null, reversedBy: null }
const described = { appKey: editor.key, appName: editor.name, publisher: 'Example Corp', signature: 'valid' as const, missing: false, own: false }
const fwRule: T.FirewallRule = { name: 'Example rule', label: null, description: 'Synthetic.', group: null, outbound: false, block: false, enabled: true, program: 'C:\\Program Files\\Example\\editor.exe', remote: '*', localPorts: '443', protocol: 'TCP', profiles: 'All networks', own: false }
const day: T.HealthDay = { day: '2026-01-02', score: 71, categories: [{ name: 'Security', score: 55, weight: 30, reasons: [['7-Zip has a known vulnerability', 45]], note: null }, { name: 'Reliability', score: null, weight: 20, reasons: [], note: 'The event log has not been read yet.' }] }
const specs: T.Specs = { hostName: 'TEST-PC', os: 'Windows 11', osBuild: '26100', cpuModel: 'Example CPU', physicalCores: 2, logicalCores: 4, memTotal: 16 * GB, arch: 'x86_64', elevated: false }
const health: T.SystemHealth = {
  current: day,
  history: [{ ...day, day: '2026-01-01', score: 80 }, day],
  hardware: { readAt: NOW, manufacturer: 'Example', model: 'Desktop 1', edition: 'Pro', release: '24H2', graphics: [['Example Graphics', '1.0']], drives: [{ name: 'Example SSD', media: 'SSD', bus: 'NVMe', size: 500 * GB, health: 'healthy' }], battery: null, security: [{ name: 'Virus protection', state: 'on', detail: '' }], lastUpdate: ['KB1', '2026-01-01'], missing: [] },
  log: [{ ts: NOW - HOUR, log: 'Application', source: 'Application Error', eventId: 1000, category: 'app_crash', title: 'editor.exe crashed', detail: 'Version 1.0' }],
  logDays: 14,
  firewall: [['Private networks', true]],
  specs,
  uptime: 7200,
}
const snapshot: T.SnapshotInfo = { id: 's1', name: 'Before the update', ts: NOW - 24 * HOUR, appVersion: '1.2.0', sections: { Software: 3, Startup: 1 }, missing: [] }

/** One entry per backend command. Tests change what they need. */
export const answers = () => ({
  action_center: { findings: findings.map((f, i) => ({ ...f, suggestions: i ? [] : [{ label: 'Update to 24.09', description: 'Installs the fixed version.', risk: 'moderate', administrator: 'sometimes', reversible: false, request: update }] })), actions: [action], counts: { open: 3, critical: 0, highPriority: 1, recommended: 1, running: 0, completed: 1, failed: 0, attention: 0 } } as T.ActionCenter,
  action_definitions: [definition],
  action_history: [action],
  action_prepare: { token: 't1', definition, title: 'Update 7-Zip', target: '7-Zip', outcome: 'Version 24.09 replaces version 23.01.', facts: [['Publisher', 'Igor Pavlov']], warnings: ['Close 7-Zip first.'], administrator: true, undoNote: 'The older version is not kept.', reversible: false, refused: null, confirm: 'check', phrase: null } as T.ActionPreview,
  action_prepare_undo: { token: 't2', definition, title: 'Allow Helper at startup', target: 'Helper', outcome: 'Helper starts with Windows again.', facts: [], warnings: [], administrator: false, undoNote: 'It can be turned off again.', reversible: true, refused: null, confirm: 'click', phrase: null } as T.ActionPreview,
  action_cancel: null,
  action_confirm: { ...action, id: 'a2', name: 'Update 7-Zip', category: 'software', verification: 'Version 24.09 is installed now.' } as T.ActionRecord,
  action_recheck: action,
  review_finding: null,
  startup_manager: {
    entries: [{ ...described, name: 'Helper', command: '"C:\\Program Files\\Example\\editor.exe" --tray', location: 'Registry: current user', exe: null, enabled: true, firstSeen: NOW - HOUR, changeable: true, administrator: false }],
    tasks: [
      { ...described, path: '\\Example\\Update', name: 'Example update', enabled: true, author: 'Example Corp', exe: null, arguments: null, trigger: 'At sign-in', lastRun: NOW - HOUR, windows: false },
      { ...described, path: '\\Microsoft\\Windows\\Task', name: 'Windows task', enabled: true, author: 'Microsoft', exe: null, arguments: null, trigger: 'At startup', lastRun: null, windows: true },
    ],
    tasksError: null,
    services: [{ ...described, name: 'ExampleService', displayName: 'Example Service', state: 'Running', start: 'automatic', path: null }],
    changes: [{ ts: NOW - HOUR, area: 'startup', item: 'Helper', detail: 'Added' }],
    checked: NOW,
  } as T.StartupManager,
  firewall_view: { profiles: [['Private networks', true], ['Public networks', true]], rules: [{ ...fwRule, name: 'Sentinel: block editor.exe', own: true, block: true, outbound: true }, fwRule, { ...fwRule, name: '@{Example.App_1.0?ms-resource://x}', enabled: false }], checked: NOW } as T.FirewallView,
  endpoints: [{ appKey: editor.key, addr: '93.184.216.34', firstSeen: NOW - HOUR }],
  software_history: [{ ts: NOW - HOUR, area: 'software', item: '7-Zip', detail: 'Updated from 22.01 to 23.01' }] as T.Change[],
  system_health: health,
  refresh_health: health,
  data_sources: { online: [{ name: 'National Vulnerability Database', host: 'services.nvd.nist.gov', purpose: 'Published vulnerabilities', state: 'current', lastAttempt: NOW - HOUR, lastSuccess: NOW - HOUR, error: null, entries: 1, note: null }, { name: 'CISA', host: 'www.cisa.gov', purpose: 'Known exploited vulnerabilities', state: 'never', lastAttempt: null, lastSuccess: null, error: null, entries: null, note: null }], onlineAllowed: false, database: { bytes: 5 * MB, tables: [['events', 3]], intact: true } } as T.DataSources,
  own_components: { components: [{ name: 'Project Sentinel', role: 'program', path: 'C:\\Apps\\project-sentinel.exe', version: '1.2.0', detail: 'The program that is running now.', evidence: ['Same file contents.'], confidence: 'high' }], processes: [], cpu: 0.4, mem: 90 * MB, integrity: 'unchanged' } as T.OwnComponents,
  snapshots: [snapshot],
  take_snapshot: snapshot,
  compare_snapshot: { old: snapshot, new: { ...snapshot, id: 'now', name: 'Now', ts: NOW }, differences: [{ section: 'Startup', item: 'Helper', change: 'modified', before: 'off', after: 'on', restore: { action: 'startup.set', location: 'Registry: current user', name: 'Helper', command: 'x', enabled: false } }, { section: 'Software', item: '7-Zip', change: 'modified', before: '22.01', after: '23.01', restore: null }], notCompared: [] } as T.Comparison,
  delete_snapshot: null,
  export_snapshot: 'C:\\Users\\test\\Documents\\Sentinel Reports\\Sentinel snapshot 1.json',
  rules: [{ id: 'storage_free', name: 'Low storage', kind: 'storage_free', threshold: 10, enabled: true, quietHours: 24, lastTriggered: null, lastMessage: null }] as T.MaintenanceRule[],
  save_rules: [] as T.MaintenanceRule[],
  diagnostics: { sentinel: '1.2.0', findings: { 'cpu open': 1 } },
  export_diagnostics: 'C:\\Users\\test\\Documents\\Sentinel Reports\\Sentinel diagnostics 1.json',
  overview: { health: 71, pressure: 5, sample: sample(NOW), volumes: [volume], processCount: 5, appCount: 3, connectionCount: 1, security: { critical: 0, high: 1, medium: 1, low: 0, unverified: 0 }, outdated: 1, updatesChecked: NOW - HOUR, vulnUpdated: NOW - HOUR, investigations: 1, recommendations: findings.slice(0, 3), openFindings: 3, events, cleanup: null } as T.Overview,
  recent_samples: samples,
  samples,
  process_points: samples.slice(0, 5).map((s) => ({ ts: s.ts, pid: 20, startTime: 1, appKey: editor.key, name: 'editor.exe', cpu: 10, mem: 900 * MB, disk: 0 })) as T.ProcessPoint[],
  specs,
  status: { started: NOW, sources: { processes: { ok: true, lastSuccess: NOW, lastError: null, failures: 0 }, 'network connections': { ok: false, lastSuccess: null, lastError: 'Access was denied', failures: 2 } } } as T.SourceStatus,
  processes,
  process_detail: { process: processes[1], children: [processes[2]], ancestors: [processes[0]], connections: [connection('editor.exe', {})], file: { path: 'C:\\Program Files\\Example\\editor.exe', company: 'Example Corp', product: 'Editor', description: 'Text Editor', version: '1.0', size: 5 * MB, signature: { status: 'valid', signer: 'Example Corp', detail: '' } }, services: [], history: [] } as T.ProcessDetail,
  connections: [connection('editor.exe', {}), connection('svchost.exe', { pid: 31, appKey: null, remoteAddr: null, remotePort: null, localPort: 135, state: 'Listening', scope: 'listening' })],
  address_owner: { network: 'EXAMPLE-NET', organization: 'Example Hosting', country: 'US', range: '93.184.216.0 - 93.184.216.255' },
  applications: [
    { ...zip, running: false, mem: 0, online: 0, score: 60 },
    { ...editor, running: true, mem: 980 * MB, online: 1, score: 40 },
    { ...runtime, running: false, mem: 0, online: 0, score: 0 },
  ] as T.AppRow[],
  app_profile: { app: editor, file: null, processes: [processes[1]], startup: [], events, connections: [connection('editor.exe', {})], findings: [findings[1]], observations: [{ text: 'It connected to the internet.', level: 'ordinary', basis: 'observed' }, { text: 'It was recently added to startup.', level: 'investigate', basis: 'inferred' }], summary: 'Text Editor behaves like a typical desktop application.', update: null, vulnerabilities: [], coverage: { checked: false, outdated: false, lastChecked: null, identified: false, confidence: null, incomparable: 0 }, vendorUrl: null, supportNote: null, visibility: 'Sentinel runs without administrator rights.' } as T.AppProfile,
  startup_entries: [{ name: 'Helper', command: '"C:\\Program Files\\Example\\editor.exe" --tray', location: 'Current user Run key', exe: null, enabled: true, appKey: editor.key, appName: editor.name }] as T.StartupEntry[],
  events,
  findings,
  set_finding_status: null,
  investigations: [{ id: 'inv:1', title: 'Text Editor: 2 related findings', summary: 'Two things happened close together.', uncertainty: 'Being close in time does not prove a cause.', appKey: editor.key, appName: editor.name, score: 63, severity: 'high', confidence: 'medium', modules: ['behavior', 'software'], findings: findings.slice(0, 2), timeline: events, gaps: [[NOW - 50 * 60_000, NOW - 30 * 60_000]], nextSteps: ['Look at the timeline.'], firstSeen: NOW - HOUR, lastSeen: NOW }] as T.Investigation[],
  software: [software(zip, { high: 1, knownExploited: 1, vendorUrl: 'https://www.7-zip.org/', update: { name: '7-Zip', id: '7zip.7zip', installed: '23.01', available: '24.09', appKey: zip.key, certain: true }, coverage: { checked: true, outdated: false, lastChecked: NOW - HOUR, identified: true, confidence: 'high', incomparable: 0 } }), software(editor), software(runtime)],
  vulnerabilities: { exploited: {}, coverage: [{ key: zip.key, name: zip.name, version: '23.01', state: 'covered', lastChecked: NOW - HOUR, matches: 1, incomparable: 0 }, { key: editor.key, name: editor.name, version: '1.0', state: 'not_covered', lastChecked: null, matches: 0, incomparable: 0 }], matches: [match], lastUpdate: NOW - HOUR, lastUpdateCheck: NOW - HOUR } as T.Vulnerabilities,
  refresh_inventory: null,
  check_updates: 1,
  update_vulnerabilities: { running: false, done: 1, total: 1, current: '', errors: [] } as T.TaskState,
  task: { running: false, done: 0, total: 0, current: '', errors: [] } as T.TaskState,
  volumes: [{ volume, forecast: null, history: [] }] as T.VolumeDetail[],
  start_scan: null,
  cancel_scan: null,
  scan_status: { running: false, root: '', files: 0, bytes: 0, hasResult: true } as T.ScanStatus,
  scan_result: {
    root: 'C:\\Users\\test',
    started: NOW - 5000,
    finished: NOW,
    tree: dir('C:\\Users\\test', 10 * GB, [dir('C:\\Users\\test\\Videos', 7 * GB, [dir('C:\\Users\\test\\Videos\\Trips', 6 * GB)]), dir('C:\\Users\\test\\Documents', 2 * GB)]),
    largeFiles: [{ path: 'C:\\Users\\test\\Videos\\Trips\\film.mp4', size: 3 * GB, modified: NOW - 90 * 24 * HOUR, kind: 'Videos' }],
    oldLogs: [],
    kinds: [['Videos', 7 * GB, 12], ['Documents', 2 * GB, 300]],
    duplicates: [],
    leftovers: [],
    growth: [],
    unreadable: 0,
    skippedLinks: 0,
    cancelled: false,
  } as T.ScanResult,
  cleanup_candidates: [rule('browser-cache', 'Example Browser cache'), rule('temp', 'Old temporary files', { app: 'Windows', category: 'temporary', size: 40 * MB, minAgeDays: 7 }), rule('chat-cache', 'Chat cache', { app: 'Chat', blockedBy: 'chat.exe' })],
  cleanup_plan: { id: 'plan-1', created: NOW, items: [{ ruleId: 'browser-cache', app: 'Example Browser', path: 'C:\\Users\\test\\AppData\\Local\\browser-cache\\data_1', size: 5 * MB, modified: 0 }], totalSize: 5 * MB, fileCount: 1, rules: [rule('browser-cache', 'Example Browser cache')], permanentReason: null } as T.Plan,
  cleanup_execute: { ...restored, id: 'c1', action: 'quarantine' } as T.CleanupResult,
  cleanup_history: [{ ...restored, id: 'c0', action: 'quarantine', skippedCount: 1, skipped: [{ path: 'C:\\x\\locked', reason: 'in use' }] }] as T.CleanupResult[],
  quarantine: { size: 5 * MB, expired: 0, items: [{ id: 'q1', batch: 'c0', ts: NOW - HOUR, original: 'C:\\Users\\test\\AppData\\Local\\browser-cache\\old', stored: 'x', size: 5 * MB, app: 'Example Browser', state: 'held' }] } as T.Quarantine,
  quarantine_restore: restored,
  quarantine_purge: { ...restored, action: 'purge' } as T.CleanupResult,
  settings,
  save_settings: settings,
  notifications: [{ id: 1, ts: NOW, module: 'software', severity: 'high', title: '7-Zip has a known vulnerability', body: 'Update it.', findingId: 'vuln:desktop:7-zip', read: false }] as T.Notification[],
  mark_notifications_read: null,
  clear_notifications: null,
  clear_history: null,
  export_report: 'C:\\Users\\test\\Documents\\Sentinel Reports\\Sentinel report 1.html',
  export_investigation: 'C:\\Users\\test\\Documents\\Sentinel Reports\\Sentinel investigation 1.json',
  sentinel_update: { current: '1.0.0', latest: '1.0.0', available: false, checked: NOW - HOUR } as T.SentinelUpdate,
  check_sentinel_update: { current: '1.0.0', latest: '1.0.0', available: false, checked: NOW } as T.SentinelUpdate,
  app_info: { version: '1.0.0', dataDir: 'C:\\Users\\test\\AppData\\Local\\ProjectSentinel', reportsDir: 'C:\\Users\\test\\Documents\\Sentinel Reports', profileDir: 'C:\\Users\\test', methodology: [{ title: 'Severity sets the starting point', detail: 'High is 75.' }], startupError: null } as T.AppInfo,
  reveal: null,
  file_properties: null,
  open_settings_page: null,
  open_web: null,
})

export type Answers = ReturnType<typeof answers>
