import { describe, expect, it } from 'vitest'
import { comparator } from '../components/Table'
import { answers, NOW } from '../test/fixtures'
import type { CleanupResult, VolumeDetail } from '../lib/types'
import { healthText } from './Overview'
import { consumers } from './Performance'
import { matches, tree } from './Processes'
import { coverageText } from './Vulnerabilities'
import { forecastText, resultText, trail } from './Storage'
import { filterFindings } from './ActionCenter'
import { ruleName } from './Firewall'
import { compareDays } from './Health'
import { byApplication } from './Processes'

const a = answers()

describe('processes', () => {
  const rows = a.processes.map((p) => ({ ...p, depth: 0 }))
  it('keeps children under their parent and sorts each level', () => {
    const t = tree(rows, comparator((p) => p.mem, true))
    expect(t.map((p) => [p.name, p.depth])).toEqual([['explorer.exe', 0], ['editor.exe', 1], ['editor-helper.exe', 2], ['svchost.exe', 0], ['System', 0]])
  })
  it('shows a process whose parent is filtered out or unknown', () => {
    expect(tree(rows.filter((r) => r.pid !== 10), () => 0).map((p) => p.pid)).toContain(20)
    expect(tree([{ ...rows[0], ppid: rows[0].pid }], () => 0)).toHaveLength(1)
  })
  it('searches names, paths, services and PIDs', () => {
    const find = (t: string) => a.processes.filter((p) => matches(p, t, 'all')).map((p) => p.pid)
    expect(find('EDITOR')).toEqual([20, 21])
    expect(find('windows update')).toEqual([30])
    expect(find('30')).toEqual([30])
    expect(a.processes.filter((p) => matches(p, '', 'network')).map((p) => p.pid)).toEqual([20])
  })
})

describe('sorting', () => {
  it('puts missing values last in both directions and compares versions naturally', () => {
    const v = (x: { v: string | null }) => x.v
    const rows = [{ v: '1.10' }, { v: null }, { v: '1.9' }]
    expect([...rows].sort(comparator(v, false)).map(v)).toEqual(['1.9', '1.10', null])
    expect([...rows].sort(comparator(v, true)).map(v)).toEqual(['1.10', '1.9', null])
  })
})

describe('performance consumers', () => {
  it('adds processes with one name and averages over all moments', () => {
    const p = (ts: number, name: string, cpu: number, mem: number) => ({ ts, name, cpu, mem, pid: 1, startTime: 1, appKey: '', disk: 0 })
    const r = consumers([p(1, 'a', 10, 100), p(1, 'a', 10, 100), p(2, 'a', 0, 200), p(2, 'b', 8, 50)])
    expect(r.find((x) => x.name === 'a')).toMatchObject({ cpu: 10, mem: 200, peak: 20 })
    expect(r.find((x) => x.name === 'b')).toMatchObject({ cpu: 4, mem: 50 })
  })
})

describe('honest wording', () => {
  const cov = (c: object, versionKnown = true) => coverageText({ versionKnown, coverage: { checked: false, outdated: false, lastChecked: null, identified: true, confidence: 'high', incomparable: 0, ...c } })
  it('does not present unchecked software as safe', () => {
    expect(cov({ identified: false })).toBe('Not matched to the database')
    expect(cov({})).toBe('Not checked')
    expect(cov({}, false)).toBe('Version unknown')
    expect(cov({ checked: true, outdated: true })).toBe('Version changed, check again')
    expect(cov({ checked: true, lastChecked: NOW })).toBe('Checked just now')
    expect(cov({ checked: true, lastChecked: NOW, incomparable: 6 })).toBe('Checked just now, 6 records could not be compared')
  })
  it('does not forecast without history', () => {
    const v = { volume: a.volumes[0].volume, history: [], forecast: null } as VolumeDetail
    expect(forecastText(v)).toContain('Not enough history')
    expect(forecastText({ ...v, forecast: { bytesPerDay: 1024 ** 3, daysUntilFull: 90.4, reliable: false, basis: '9 measurements over 5 days' } })).toBe('Grows by about 1.0 GB a day and would be full in about 90 days (9 measurements over 5 days, low reliability).')
  })
  it('reports skipped files and health in words', () => {
    const r: CleanupResult = { id: '', ts: 0, action: 'quarantine', files: 2, size: 2048, apps: [], skipped: [{ path: 'C:\\a', reason: 'in use' }], skippedCount: 3 }
    expect(resultText(r)).toBe('2 files (2.0 KB) moved to quarantine. 3 files skipped, for example C:\\a: in use.')
    expect([healthText({ health: 95, openFindings: 0 }), healthText({ health: 70, openFindings: 2 }), healthText({ health: 20, openFindings: 9 })]).toEqual(['In good shape', 'Some things are worth a look', 'Needs your attention'])
  })
})

describe('folder trail', () => {
  it('finds the way to a nested folder without mixing up similar names', () => {
    const t = a.scan_result.tree
    expect(trail(t, 'C:\\Users\\test\\Videos\\Trips').map((n) => n.name)).toEqual(['test', 'Videos', 'Trips'])
    expect(trail(t, 'C:\\Users\\test\\Videos2')).toEqual([])
  })
})

it('filters findings by review, severity and action', () => {
  const all = answers().action_center.findings
  const base = { text: '', severity: 'all', module: 'all', status: 'open', cls: 'all', actionable: false, days: 'all' } as const
  expect(filterFindings(all, base)).toHaveLength(3)
  expect(filterFindings(all, { ...base, severity: 'high' })).toHaveLength(1)
  expect(filterFindings(all, { ...base, actionable: true })).toHaveLength(1)
  expect(filterFindings(all, { ...base, status: 'acknowledged' })).toHaveLength(0)
  expect(filterFindings([{ ...all[0], review: 'acknowledged' }], { ...base, status: 'acknowledged' })).toHaveLength(1)
  expect(filterFindings(all, { ...base, days: '1' }, Date.now() + 3 * 86_400_000)).toHaveLength(0)
})

it('sums the processes of an application', () => {
  const p = answers().processes.map((x) => ({ ...x, appKey: 'one' }))
  const [g] = byApplication(p)
  expect(g.count).toBe(5)
  expect(g.mem).toBe(p.reduce((n, x) => n + x.mem, 0))
})

it('names firewall rules of store apps even without their text', () => {
  const [, plain, store] = answers().firewall_view.rules
  expect(ruleName(plain)).toBe('Example rule')
  expect(ruleName(store)).toBe('Example.App')
  expect(ruleName({ ...store, label: 'Example' })).toBe('Example')
})

it('compares health only when both days have a score', () => {
  const [a, b] = answers().system_health.history
  expect(compareDays([a, b])).toBe('9 points lower than on 2026-01-01.')
  expect(compareDays([{ ...a, score: null }, b])).toBeUndefined()
})
