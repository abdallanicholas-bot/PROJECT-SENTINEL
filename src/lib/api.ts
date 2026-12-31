import { invoke } from '@tauri-apps/api/core'
import type * as T from './types'

/** False when the page is opened in an ordinary browser, where nothing can be measured. */
export const hasBackend = () => '__TAURI_INTERNALS__' in window

export type SettingsPage = 'security' | 'startup' | 'apps' | 'update' | 'storage' | 'network' | 'privacy' | 'camera' | 'microphone' | 'location'

export const api = {
  overview: () => invoke<T.Overview>('overview'),
  recentSamples: () => invoke<T.SystemSample[]>('recent_samples'),
  samples: (from: number, to: number) => invoke<T.SystemSample[]>('samples', { from, to }),
  processPoints: (from: number, to: number) => invoke<T.ProcessPoint[]>('process_points', { from, to }),
  specs: () => invoke<T.Specs>('specs'),
  status: () => invoke<T.SourceStatus>('status'),
  processes: () => invoke<T.ProcessInfo[]>('processes'),
  processDetail: (pid: number) => invoke<T.ProcessDetail>('process_detail', { pid }),
  connections: (includeClosed: boolean) => invoke<T.Connection[]>('connections', { includeClosed }),
  addressOwner: (address: string) => invoke<{ network: string | null; organization: string | null; country: string | null; range: string }>('address_owner', { address }),
  applications: () => invoke<T.AppRow[]>('applications'),
  appProfile: (key: string) => invoke<T.AppProfile>('app_profile', { key }),
  startupEntries: () => invoke<T.StartupEntry[]>('startup_entries'),
  events: (query: T.EventQuery) => invoke<T.SentinelEvent[]>('events', { query }),
  findings: () => invoke<T.Finding[]>('findings'),
  setFindingStatus: (id: string, status: T.FindingStatus) => invoke<void>('set_finding_status', { id, status }),
  investigations: () => invoke<T.Investigation[]>('investigations'),
  software: () => invoke<T.SoftwareItem[]>('software'),
  vulnerabilities: () => invoke<T.Vulnerabilities>('vulnerabilities'),
  refreshInventory: () => invoke<void>('refresh_inventory'),
  checkUpdates: () => invoke<number>('check_updates'),
  sentinelUpdate: () => invoke<T.SentinelUpdate>('sentinel_update'),
  checkSentinelUpdate: () => invoke<T.SentinelUpdate>('check_sentinel_update'),
  updateVulnerabilities: (key?: string) => invoke<T.TaskState>('update_vulnerabilities', { key: key ?? null }),
  task: () => invoke<T.TaskState>('task'),
  volumes: () => invoke<T.VolumeDetail[]>('volumes'),
  startScan: (root: string, duplicates: boolean) => invoke<void>('start_scan', { root, duplicates }),
  cancelScan: () => invoke<void>('cancel_scan'),
  scanStatus: () => invoke<T.ScanStatus>('scan_status'),
  scanResult: () => invoke<T.ScanResult | null>('scan_result'),
  cleanupCandidates: () => invoke<T.Candidate[]>('cleanup_candidates'),
  cleanupPlan: (rules: string[]) => invoke<T.Plan>('cleanup_plan', { rules }),
  cleanupExecute: (confirmation: { planId: string; confirmed: boolean; fileCount: number; totalSize: number; allowPermanent: boolean }) => invoke<T.CleanupResult>('cleanup_execute', { confirmation }),
  cleanupHistory: () => invoke<T.CleanupResult[]>('cleanup_history'),
  quarantine: () => invoke<T.Quarantine>('quarantine'),
  quarantineRestore: (ids: string[]) => invoke<T.CleanupResult>('quarantine_restore', { ids }),
  quarantinePurge: (ids: string[]) => invoke<T.CleanupResult>('quarantine_purge', { ids, confirmedCount: ids.length }),
  settings: () => invoke<T.Settings>('settings'),
  saveSettings: (settings: T.Settings) => invoke<T.Settings>('save_settings', { settings }),
  notifications: () => invoke<T.Notification[]>('notifications'),
  markNotificationsRead: () => invoke<void>('mark_notifications_read'),
  clearNotifications: () => invoke<void>('clear_notifications'),
  clearHistory: () => invoke<void>('clear_history'),
  exportReport: (hours: number, format: string) => invoke<string>('export_report', { hours, format }),
  exportInvestigation: (id: string) => invoke<string>('export_investigation', { id }),
  appInfo: () => invoke<T.AppInfo>('app_info'),
  reveal: (path: string) => invoke<void>('reveal', { path }),
  fileProperties: (path: string) => invoke<void>('file_properties', { path }),
  openSettingsPage: (page: SettingsPage) => invoke<void>('open_settings_page', { page }),
  openWeb: (url: string) => invoke<void>('open_web', { url }),
}

/** Backend errors arrive as `{ code, message }`. */
export function errorText(e: unknown): string {
  if (e && typeof e === 'object' && 'message' in e) return String(e.message)
  return String(e)
}
