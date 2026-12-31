// Starts the packaged program with its own temporary data folder and drives its real window.
// SENTINEL_EXE names the program. Nothing here cleans, sends or changes anything outside that folder.
import { chromium, expect, test, type Browser, type Page } from '@playwright/test'
import { spawn, type ChildProcess } from 'node:child_process'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const PORT = 9322
const exe = process.env.SENTINEL_EXE ?? ''
const dir = mkdtempSync(join(tmpdir(), 'sentinel-app-test-'))
let program: ChildProcess
let browser: Browser
let page: Page
const errors: string[] = []

async function launch() {
  const started = Date.now()
  program = spawn(exe, [], { env: { ...process.env, SENTINEL_DATA_DIR: dir, WEBVIEW2_USER_DATA_FOLDER: join(dir, 'webview'), WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${PORT}` } })
  // Attaching before the page has loaded would interrupt its navigation.
  const loaded = () => fetch(`http://127.0.0.1:${PORT}/json`).then((r) => r.json()).then((l: { url: string; title: string }[]) => l.some((x) => x.url.includes('tauri.localhost') && x.title === 'Project Sentinel'), () => false)
  await expect.poll(loaded, { timeout: 40_000 }).toBe(true).catch(async () => {
    const pages = await fetch(`http://127.0.0.1:${PORT}/json`).then((r) => r.text(), (e: Error) => `no answer, ${e.message}`)
    const log = join(dir, 'sentinel.log')
    throw new Error(`The window did not load. Exit code: ${program.exitCode}. Files: ${readdirSync(dir).join(', ')}. Browser: ${pages}. Log: ${existsSync(log) ? readFileSync(log, 'utf8') : 'none'}`)
  })
  console.log(`${process.env.GITHUB_ACTIONS ? '\n::notice::' : ''}The window loaded after ${Date.now() - started} ms`)
  await expect(async () => {
    browser = await chromium.connectOverCDP(`http://127.0.0.1:${PORT}`)
  }).toPass({ timeout: 40_000 })
  await expect.poll(() => browser.contexts()[0].pages().length).toBeGreaterThan(0)
  page = browser.contexts()[0].pages()[0]
  page.on('pageerror', (e) => errors.push(e.message))
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()))
  await expect(page.getByRole('navigation', { name: 'Sections' })).toBeVisible({ timeout: 30_000 })
}

async function stop() {
  await browser?.close().catch(() => {})
  if (program && program.exitCode === null) {
    const gone = new Promise((r) => program.once('exit', r))
    program.kill()
    await gone
  }
}

const open = (hash: string) => page.evaluate((h) => void (location.hash = h), `#/${hash}`)
const rows = (table: string) => page.getByRole('table', { name: table, exact: true }).locator('tbody tr')

test.describe.configure({ mode: 'serial' })
test.beforeAll(async () => {
  expect(existsSync(exe), 'SENTINEL_EXE must name the packaged program').toBe(true)
  await launch()
})
test.afterAll(async () => {
  await stop()
  await new Promise((r) => setTimeout(r, 1500))
  // WebView2 can hold its files for a moment longer. A leftover temporary folder says nothing about Sentinel.
  try {
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 500 })
  } catch (e) {
    console.warn(`The test folder was not removed: ${e}`)
  }
})

test('every section opens with real data and without errors', async () => {
  for (const [hash, title] of [['performance', 'Performance'], ['processes', 'Processes'], ['security', 'Application Security'], ['network', 'Network Activity'], ['software', 'Software Management'], ['vulnerabilities', 'Vulnerabilities'], ['actions', 'Action Center'], ['health', 'System Health'], ['firewall', 'Firewall Management'], ['startup', 'Startup Manager'], ['snapshots', 'System Snapshots'], ['storage', 'Storage & Cleanup'], ['investigations', 'Investigations'], ['reports', 'Reports'], ['settings', 'Settings'], ['overview', 'Overview']]) {
    await open(hash)
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(title)
    await page.waitForTimeout(700)
    await expect(page.getByRole('alert')).toHaveCount(0)
    if (process.env.SENTINEL_SHOTS) await page.screenshot({ path: join(process.env.SENTINEL_SHOTS, `app-${hash}.png`) })
  }
  expect(errors).toEqual([])
})

test('the new sections show this computer', async () => {
  await open('firewall')
  await expect.poll(() => rows('Firewall rules').count(), { timeout: 20_000 }).toBeGreaterThan(10)
  await open('health')
  await page.getByRole('tab', { name: 'Hardware and Windows' }).click()
  await expect(page.getByRole('heading', { name: 'Drives' })).toBeVisible({ timeout: 40_000 })
  await open('snapshots')
  await page.getByLabel('Name of the snapshot').fill('Test')
  await page.getByRole('button', { name: 'Take snapshot' }).click()
  await page.getByLabel('Compare Test with').selectOption('now', { timeout: 40_000 })
  await expect(page.getByText(/difference/).first()).toBeVisible({ timeout: 40_000 })
})

test('monitoring delivers live values', async () => {
  await open('processes')
  await expect.poll(() => rows('Processes').count(), { timeout: 20_000 }).toBeGreaterThan(20)
  await page.getByRole('searchbox').fill('explorer.exe')
  await expect(rows('Processes').first()).toContainText('explorer.exe')
  await open('network')
  await expect.poll(() => rows('Connections').count(), { timeout: 20_000 }).toBeGreaterThan(3)
  await open('software')
  await expect.poll(() => rows('Installed software').count(), { timeout: 60_000 }).toBeGreaterThan(3)
  await open('settings')
  await expect(page.getByText('Working').first()).toBeVisible()
  await expect(page.getByText('Not available')).toHaveCount(0)
})

test('reports are written', async () => {
  for (const format of ['json', 'html', 'pdf']) {
    await open('reports')
    await page.getByLabel('Format').selectOption(format)
    await page.getByRole('button', { name: 'Create report' }).click()
    const name = page.locator('main li span').filter({ hasText: new RegExp(`\\.${format}$`) }).first()
    await expect(name).toBeVisible({ timeout: 60_000 })
    const data = readFileSync(join(dir, 'reports', (await name.textContent())!))
    if (format === 'json') expect(JSON.parse(data.toString())).toBeTruthy()
    if (format === 'html') expect(data.toString()).toContain('<html')
    if (format === 'pdf') expect(data.subarray(0, 5).toString()).toBe('%PDF-')
  }
})

test('the backend refuses unsafe requests from the interface', async () => {
  const call = (cmd: string, args: object) =>
    page.evaluate(async ([c, a]) => {
      const t = (window as unknown as { __TAURI_INTERNALS__: { invoke: (c: string, a: object) => Promise<unknown> } }).__TAURI_INTERNALS__
      return t.invoke(c as string, a as object).then(() => 'accepted', () => 'refused')
    }, [cmd, args] as const)
  expect(await call('open_web', { url: 'file:///C:/Windows/System32/calc.exe' })).toBe('refused')
  expect(await call('open_settings_page', { page: 'calc' })).toBe('refused')
  expect(await call('reveal', { path: '\\\\server\\share' })).toBe('refused')
  expect(await call('cleanup_execute', { confirmation: { planId: 'invented', confirmed: true, fileCount: 1, totalSize: 1, allowPermanent: true } })).toBe('refused')
  expect(await call('action_confirm', { consent: { token: 'invented', understood: true, typed: '' } })).toBe('refused')
  expect(await call('action_prepare', { request: { action: 'run', command: 'calc.exe' }, finding: null })).toBe('refused')
  expect(await call('action_prepare', { request: { action: 'firewall.block', program: null, address: null, outbound: true }, finding: null }), 'a rule for everything').toBe('refused')
  expect(await call('address_owner', { address: '8.8.8.8' }), 'online lookups are off').toBe('refused')
})

test('settings survive a restart', async () => {
  await page.getByRole('button', { name: 'No', exact: true }).click()
  await expect(page.getByText(/Tell you when a new version/)).toHaveCount(0)
  await open('settings')
  await page.getByRole('combobox', { name: 'Theme' }).selectOption('light')
  await expect.poll(() => page.evaluate(() => document.documentElement.dataset.theme)).toBe('light')
  await stop()
  await new Promise((r) => setTimeout(r, 2000))
  await launch()
  await expect.poll(() => page.evaluate(() => document.documentElement.dataset.theme)).toBe('light')
  await expect(page.getByText(/Tell you when a new version/), 'the question about updates is asked once').toHaveCount(0)
  expect(existsSync(join(dir, 'sentinel.log')), 'no panic was logged').toBe(false)
})
