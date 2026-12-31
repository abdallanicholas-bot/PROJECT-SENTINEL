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
  source: 'desktop' | 'store' | 'tool' | 'observed'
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
  health: number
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
