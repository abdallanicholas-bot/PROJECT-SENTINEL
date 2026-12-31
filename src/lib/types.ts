// Mirrors the JSON produced by crates/sentinel-core.
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical'
export type Confidence = 'low' | 'medium' | 'high'
export type Module = 'performance' | 'behavior' | 'software' | 'storage'
export type FindingStatus = 'open' | 'resolved' | 'dismissed'
export type RecommendationClass = 'informational' | 'recommended' | 'requires_attention'

export interface SystemSample {
  ts: number
  cpu: number
  cores: number[]
  memTotal: number
  memUsed: number
  memAvailable: number
  commitUsed: number | null
  commitLimit: number | null
  diskReadBps: number
  diskWriteBps: number
  diskActive: number | null
  netRxBps: number
  netTxBps: number
  gpu: number | null
  processCount: number
  uptimeS: number
}

export interface ProcessInfo {
  pid: number
  ppid: number | null
  name: string
  exe: string | null
  appKey: string
  appName: string
  publisher: string | null
  cpu: number
  mem: number
  diskReadBps: number
  diskWriteBps: number
  connections: number
  startTime: number
  status: string
  services: string[]
  /** Which part of Sentinel this is. */
  own?: string | null
}

export interface ProcessPoint {
  ts: number
  pid: number
  startTime: number
  appKey: string
  name: string
  cpu: number
  mem: number
  disk: number
}

export interface Volume {
  mount: string
  label: string
  fs: string
  total: number
  free: number
}

export interface VolumeDetail {
  volume: Volume
  forecast: { bytesPerDay: number; daysUntilFull: number | null; reliable: boolean; basis: string } | null
  history: { ts: number; path: string; total: number; used: number }[]
}

export interface Specs {
  hostName: string
  os: string
  osBuild: string
  cpuModel: string
  physicalCores: number
  logicalCores: number
  memTotal: number
  arch: string
  elevated: boolean
}

export interface SentinelEvent {
  id: number
  ts: number
  kind: string
  severity: Severity
  appKey: string | null
  pid: number | null
  title: string
  detail: string
}

export interface EventQuery {
  from?: number
  to?: number
  kinds?: string[]
  appKey?: string
  search?: string
  minSeverity?: Severity
  limit?: number
  offset?: number
}

export interface Finding {
  id: string
  module: Module
  kind: string
  title: string
  what: string
  why: string
  evidence: string[]
  severity: Severity
  confidence: Confidence
  basis: 'observed' | 'inferred'
  impact: number
  score: number
  scoreParts: { label: string; value: number }[]
  class: RecommendationClass
  nextSteps: string[]
  appKey: string | null
  appName: string | null
  firstSeen: number
  lastSeen: number
  status: FindingStatus
  /** Set by the user while the finding stays open. */
  review?: 'acknowledged' | 'investigating' | null
}

export interface Investigation {
  id: string
  title: string
  summary: string
  uncertainty: string
  appKey: string | null
  appName: string | null
  score: number
  severity: Severity
  confidence: Confidence
  modules: Module[]
  findings: Finding[]
  timeline: SentinelEvent[]
  gaps: [number, number][]
  nextSteps: string[]
  firstSeen: number
  lastSeen: number
}

export interface Signature {
  status: 'valid' | 'unsigned' | 'invalid' | 'unknown'
  signer: string | null
  detail: string
}

export interface Application {
  key: string
  name: string
  publisher: string | null
  version: string | null
  installLocation: string | null
  installDate: string | null
  source: 'desktop' | 'store' | 'tool' | 'observed' | 'package' | 'flatpak' | 'snap' | 'homebrew'
  executables: string[]
  startup: string[]
  services: string[]
  signature: Signature | null
  size: number | null
  notes: string[]
  systemComponent: boolean
}

export interface AppRow extends Application {
  running: boolean
  mem: number
  online: number
  score: number
}

export interface FileDetails {
  path: string
  company: string | null
  product: string | null
  description: string | null
  version: string | null
  size: number | null
  signature: Signature | null
}

export interface StartupEntry {
  name: string
  command: string
  location: string
  exe: string | null
  enabled: boolean | null
  appKey?: string | null
  appName?: string | null
}

export interface Connection {
  pid: number
  process: string
  appKey: string | null
  protocol: string
  localAddr: string
  localPort: number
  remoteAddr: string | null
  remotePort: number | null
  state: string
  scope: string
  hostname: string | null
  firstSeen: number
  lastSeen: number
  active: boolean
}

export interface UpdateInfo {
  name: string
  id: string
  installed: string
  available: string
  appKey: string | null
  certain: boolean
}

export interface Coverage {
  checked: boolean
  outdated: boolean
  lastChecked: number | null
  identified: boolean
  confidence: Confidence | null
  /** Records that could not be compared with the installed version. */
  incomparable: number
}

export interface SoftwareItem extends Application {
  update: UpdateInfo | null
  coverage: Coverage
  critical: number
  high: number
  medium: number
  low: number
  unverified: number
  knownExploited: number
  support: 'unsupported' | 'unknown'
  supportNote: string | null
  vendorUrl: string | null
  versionKnown: boolean
  running: boolean
}

export interface VulnMatch {
  cve: {
    id: string
    description: string
    severity: Severity
    cvss: number | null
    cvssVersion: string | null
    vector: string | null
    published: string
    modified: string
    references: string[]
    knownExploited: boolean
    requiredAction: string | null
  }
  appKey: string
  appName: string
  installed: string | null
  confidence: Confidence
  reason: string
  fixedIn: string | null
  affected: string
  checked: number
}

export interface Vulnerabilities {
  matches: VulnMatch[]
  /** Entries of CISA's catalog for the matches above. */
  exploited: Record<string, { added: string; due: string; ransomware: boolean }>
  coverage: { key: string; name: string; version: string | null; state: 'covered' | 'not_covered' | 'unknown'; lastChecked: number | null; matches: number; incomparable: number }[]
  lastUpdate: number | null
  lastUpdateCheck: number | null
}

export interface AppProfile {
  app: Application
  file: FileDetails | null
  processes: ProcessInfo[]
  startup: StartupEntry[]
  events: SentinelEvent[]
  connections: Connection[]
  findings: Finding[]
  observations: { text: string; level: 'ordinary' | 'notable' | 'investigate'; basis: 'observed' | 'inferred' }[]
  summary: string
  update: UpdateInfo | null
  vulnerabilities: VulnMatch[]
  coverage: Coverage
  vendorUrl: string | null
  supportNote: string | null
  visibility: string
}

export interface ProcessDetail {
  process: ProcessInfo
  children: ProcessInfo[]
  ancestors: ProcessInfo[]
  connections: Connection[]
  services: { name: string; displayName: string; state: string }[]
  file: FileDetails | null
  history: ProcessPoint[]
}

export interface TaskState {
  running: boolean
  done: number
  total: number
  current: string
  errors: string[]
}

export interface DirNode {
  name: string
  path: string
  size: number
  files: number
  children: DirNode[]
  other: number
}

export interface FileItem {
  path: string
  size: number
  modified: number
  kind: string
}

export interface ScanResult {
  root: string
  started: number
  finished: number
  tree: DirNode
  largeFiles: FileItem[]
  oldLogs: FileItem[]
  kinds: [string, number, number][]
  duplicates: { size: number; wasted: number; paths: string[] }[]
  leftovers: { path: string; size: number; lastChanged: number; reason: string }[]
  growth: { path: string; from: number; to: number }[]
  unreadable: number
  skippedLinks: number
  cancelled: boolean
}

export interface ScanStatus {
  running: boolean
  root: string
  files: number
  bytes: number
  hasResult: boolean
}

export interface CleanupRule {
  id: string
  app: string
  category: 'temporary' | 'cache' | 'package_cache' | 'log' | 'crash_dump'
  title: string
  root: string
  reason: string
  consequence: string
  risk: Severity
  minAgeDays: number
}

export interface Candidate extends CleanupRule {
  files: number
  size: number
  reversible: boolean
  blockedBy: string | null
  unreadable: number
}

export interface Plan {
  id: string
  created: number
  items: { ruleId: string; app: string; path: string; size: number; modified: number }[]
  totalSize: number
  fileCount: number
  rules: CleanupRule[]
  permanentReason: string | null
}

export interface CleanupResult {
  id: string
  ts: number
  action: 'quarantine' | 'permanent' | 'purge' | 'restore'
  files: number
  size: number
  apps: string[]
  skipped: { path: string; reason: string }[]
  skippedCount: number
}

export interface Quarantine {
  size: number
  expired: number
  items: { id: string; batch: string; ts: number; original: string; stored: string; size: number; app: string; state: string }[]
}

export interface Notification {
  id: number
  ts: number
  module: Module
  severity: Severity
  title: string
  body: string
  findingId: string | null
  read: boolean
}

export type OverviewCard = 'resources' | 'charts' | 'recommendations' | 'security' | 'storage' | 'events'

export interface Settings {
  theme: 'dark' | 'light' | 'system'
  sampleIntervalMs: number
  processIntervalMs: number
  networkIntervalMs: number
  behaviorIntervalMs: number
  retentionDays: number
  maxEvents: number
  monitorBehavior: boolean
  monitorNetwork: boolean
  watchFolders: boolean
  onlineLookups: boolean
  resolveHostnames: boolean
  /** Null until the user has answered the question. */
  checkForUpdates: boolean | null
  includeUncertainMatches: boolean
  notifications: { desktop: boolean; performance: boolean; behavior: boolean; software: boolean; storage: boolean; minSeverity: Severity }
  quarantineDays: number
  quarantineMaxGb: number
  tempMinAgeDays: number
  logMinAgeDays: number
  closeToTray: boolean
  overviewCards: OverviewCard[]
  thresholds: { cpuPct: number; memPct: number; diskPct: number; sustainedSeconds: number; storageFreePct: number }
}

export interface Overview {
  /** Null while nothing could be read yet. */
  health: number | null
  pressure: number
  sample: SystemSample
  volumes: Volume[]
  processCount: number
  appCount: number
  connectionCount: number
  security: { critical: number; high: number; medium: number; low: number; unverified: number }
  outdated: number
  updatesChecked: number | null
  vulnUpdated: number | null
  investigations: number
  recommendations: Finding[]
  openFindings: number
  events: SentinelEvent[]
  cleanup: { size: number; categories: number; ts: number } | null
}

export interface SentinelUpdate {
  current: string
  latest: string | null
  available: boolean
  checked: number | null
}

export interface AppInfo {
  version: string
  dataDir: string
  reportsDir: string
  profileDir: string | null
  methodology: { title: string; detail: string }[]
  startupError: string | null
}

export interface SourceStatus {
  sources: Record<string, { ok: boolean; lastSuccess: number | null; lastError: string | null; failures: number }>
  started: number
}

export type Risk = 'informational' | 'low' | 'moderate' | 'high'
export type ActionStatus = 'pending' | 'approved' | 'running' | 'completed' | 'failed' | 'cancelled' | 'reversed' | 'requires_attention'

/** What the interface may ask for. The backend decides whether it is allowed. */
export type ActionRequest =
  | { action: 'process.close' | 'process.terminate'; pid: number; startTime: number }
  | { action: 'startup.set'; location: string; name: string; command: string; enabled: boolean }
  | { action: 'task.set'; path: string; enabled: boolean }
  | { action: 'service.set'; name: string; automatic: boolean }
  | { action: 'software.update'; appKey: string; version: string }
  | { action: 'software.uninstall'; appKey: string }
  | { action: 'firewall.block'; program: string | null; address: string | null; outbound: boolean }
  | { action: 'firewall.set'; name: string; enabled: boolean }
  | { action: 'firewall.remove'; name: string }
  | { action: 'settings.restore'; snapshot: string }

export interface ActionDef {
  id: string
  name: string
  description: string
  category: string
  risk: Risk
  administrator: 'none' | 'sometimes' | 'always'
  reversible: boolean
  rollback: string
  verification: string
}

export interface ActionPreview {
  token: string
  definition: ActionDef
  title: string
  target: string
  outcome: string
  facts: [string, string][]
  warnings: string[]
  administrator: boolean
  undoNote: string
  reversible: boolean
  refused: string | null
  confirm: 'click' | 'check' | 'type'
  phrase: string | null
}

export interface ActionRecord {
  id: string
  action: string
  name: string
  category: string
  risk: Risk
  status: ActionStatus
  target: string
  appKey: string | null
  findingId: string | null
  created: number
  approved: number | null
  started: number | null
  finished: number | null
  confirmation: string | null
  administrator: boolean
  result: string | null
  verified: boolean | null
  verification: string | null
  error: string | null
  undo: unknown
  undoNote: string
  reverses: string | null
  reversedBy: string | null
}

export interface Suggestion {
  label: string
  description: string
  risk: Risk
  administrator: ActionDef['administrator']
  reversible: boolean
  request: ActionRequest
}

export interface CenterFinding extends Finding {
  suggestions: Suggestion[]
}

export interface ActionCenter {
  findings: CenterFinding[]
  actions: ActionRecord[]
  counts: { open: number; critical: number; highPriority: number; recommended: number; running: number; completed: number; failed: number; attention: number }
}

interface Described {
  appKey: string | null
  appName: string | null
  publisher: string | null
  signature: Signature['status'] | null
  missing: boolean
  own: boolean
}

export interface ManagedEntry extends StartupEntry, Omit<Described, 'appKey' | 'appName'> {
  firstSeen: number | null
  changeable: boolean
  administrator: boolean
}

export interface ScheduledTask extends Described {
  path: string
  name: string
  enabled: boolean
  author: string | null
  exe: string | null
  arguments: string | null
  trigger: string
  lastRun: number | null
  windows: boolean
}

export interface ManagedService extends Described {
  name: string
  displayName: string
  state: string
  start: string | null
  path: string | null
}

export interface Change {
  ts: number
  area: string
  item: string
  detail: string
}

export interface StartupManager {
  entries: ManagedEntry[]
  tasks: ScheduledTask[]
  tasksError: string | null
  services: ManagedService[]
  changes: Change[]
  checked: number
}

export interface FirewallRule {
  name: string
  label: string | null
  description: string | null
  group: string | null
  outbound: boolean
  block: boolean
  enabled: boolean
  program: string | null
  remote: string
  localPorts: string | null
  protocol: string
  profiles: string
  own: boolean
}

export interface FirewallView {
  profiles: [string, boolean][]
  rules: FirewallRule[]
  checked: number
}

export interface HealthCategory {
  name: string
  score: number | null
  weight: number
  reasons: [string, number][]
  note: string | null
}

export interface HealthDay {
  day: string
  score: number | null
  limitedBy?: string | null
  categories: HealthCategory[]
}

export interface LogEvent {
  ts: number
  log: string
  source: string
  eventId: number
  category: string
  title: string
  detail: string
}

export interface SystemHealth {
  current: HealthDay
  history: HealthDay[]
  hardware: {
    readAt: number
    manufacturer: string | null
    model: string | null
    edition: string | null
    release: string | null
    graphics: [string, string][]
    drives: { name: string; media: string; bus: string; size: number; health: 'healthy' | 'warning' | 'critical' | 'unknown' | 'unsupported' }[]
    battery: { percent: number | null; pluggedIn: boolean; capacityPct: number | null } | null
    security: { name: string; state: 'on' | 'off' | 'attention' | 'unknown'; detail: string }[]
    lastUpdate: [string, string] | null
    missing: string[]
  } | null
  log: LogEvent[] | null
  logDays: number
  firewall: [string, boolean][] | null
  specs: Specs
  uptime: number
}

export interface DataSource {
  name: string
  host: string
  purpose: string
  state: 'never' | 'current' | 'stale' | 'failed' | 'failed_since'
  lastAttempt: number | null
  lastSuccess: number | null
  error: string | null
  entries: number | null
  note: string | null
}

export interface DataSources {
  online: DataSource[]
  onlineAllowed: boolean
  database: { bytes: number; tables: [string, number][]; intact: boolean }
}

export interface SnapshotInfo {
  id: string
  name: string
  ts: number
  appVersion: string
  sections: Record<string, number>
  missing: string[]
}

export interface Difference {
  section: string
  item: string
  change: 'added' | 'removed' | 'modified'
  before: string | null
  after: string | null
  restore: ActionRequest | null
}

export interface Comparison {
  old: SnapshotInfo
  new: SnapshotInfo
  differences: Difference[]
  notCompared: string[]
}

export interface MaintenanceRule {
  id: string
  name: string
  kind: 'storage_free' | 'update_available' | 'repeated_crashes' | 'new_startup' | 'high_memory' | 'stale_vulnerabilities'
  threshold: number
  enabled: boolean
  quietHours: number
  lastTriggered: number | null
  lastMessage: string | null
}

export interface OwnComponents {
  components: { name: string; role: 'program' | 'helper' | 'folder' | 'dependency' | 'changed' | 'unverified'; path: string | null; version: string | null; detail: string; evidence: string[]; confidence: Confidence | null }[]
  processes: ProcessInfo[]
  cpu: number
  mem: number
  integrity: string
}
