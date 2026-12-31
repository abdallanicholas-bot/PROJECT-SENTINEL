import { expect, test, type Page } from '@playwright/test'
import { installBackend } from '../../src/test/backend'
import { answers } from '../../src/test/fixtures'

const SECTIONS = ['Overview', 'Action Center', 'Performance', 'Processes', 'System Health', 'Application Security', 'Network Activity', 'Firewall Management', 'Vulnerabilities', 'Startup Manager', 'Software Management', 'Storage & Cleanup', 'System Snapshots', 'Investigations', 'Reports', 'Settings']
const errors: string[] = []

async function start(page: Page, path = '', change?: (a: ReturnType<typeof answers>) => void) {
  const a = answers()
  change?.(a)
  await page.addInitScript(installBackend, a)
  page.on('pageerror', (e) => errors.push(e.message))
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()))
  await page.goto(`/#/${path}`)
  await expect(page.getByRole('navigation', { name: 'Sections' })).toBeVisible()
}
const calls = (page: Page, cmd: string) => page.evaluate((c) => window.__backend.calls.filter((x) => x.cmd === c).map((x) => x.args), cmd)
const firstCells = (page: Page, table: string) => page.getByRole('table', { name: table }).locator('tbody tr').evaluateAll((rows) => rows.map((r) => r.querySelector('td,th')!.textContent))

test.beforeEach(() => {
  errors.length = 0
})
test.afterEach(() => expect(errors).toEqual([]))

for (const [system, agent, offered] of [
  ['Linux', 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15', 0],
  ['macOS', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)', 1],
] as const)
  test.describe(system, () => {
    test.use({ userAgent: agent })
    test('shows no control that Sentinel cannot offer there', async ({ page }) => {
      await start(page)
      for (const s of SECTIONS.filter((s) => s !== 'Firewall Management')) {
        await page.getByRole('navigation', { name: 'Sections' }).getByRole('link', { name: s }).click()
        await expect(page.getByRole('heading', { level: 1 })).toHaveText(s)
        // The answers of the test backend name Windows in places. Everything the interface itself says must not.
        await expect(page.getByRole('button', { name: /Windows|Explorer/ })).toHaveCount(0)
      }
      await expect(page.getByRole('link', { name: 'Firewall Management' })).toHaveCount(0)
      await page.goto('/#/startup')
      await expect(page.getByRole('button', { name: 'Login Items' })).toHaveCount(offered)
      await expect(page.getByRole('tab', { name: 'Scheduled tasks' })).toHaveCount(0)
      await page.getByRole('table', { name: 'Startup programs' }).locator('tbody tr').first().click()
      await expect(page.getByRole('dialog').getByText(`Sentinel shows this on ${system}`)).toBeVisible()
      await expect(page.getByRole('dialog').getByRole('button', { name: /at startup/ })).toHaveCount(0)
      await page.goto('/#/reports')
      await expect(page.getByLabel('Format').locator('option')).toHaveText(['HTML', 'JSON'])
    })
  })

test('every section opens from the navigation', async ({ page }) => {
  await start(page)
  for (const s of SECTIONS) {
    await page.getByRole('navigation', { name: 'Sections' }).getByRole('link', { name: s }).click()
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(s)
  }
})

for (const theme of ['dark', 'light'] as const)
  for (const [w, h] of [[1320, 860], [760, 560]])
    test(`no section overflows at ${w}x${h} in the ${theme} theme`, async ({ page }) => {
      await page.setViewportSize({ width: w, height: h })
      await start(page, '', (a) => {
        a.settings = { ...a.settings, theme }
        // Lengths taken from real computers.
        const long = { name: 'Vendor SupportAssist OS Recovery Plugin for Vendor Update', publisher: 'Vendor Technologies International Incorporated', version: '10.0.16 @Commit: 70751fcf866e05a69b085a8d9e233b5da81aef80' }
        a.software.push({ ...a.software[0], ...long, key: 'long' })
        a.applications.push({ ...a.applications[0], ...long, key: 'long' })
      })
      for (const s of ['overview', 'actions', 'performance', 'processes', 'health', 'security', 'network', 'firewall', 'vulnerabilities', 'startup', 'software', 'storage', 'snapshots', 'investigations', 'reports', 'settings']) {
        await page.goto(`/#/${s}`)
        await page.waitForTimeout(250)
        const over = await page.evaluate(() => [document.documentElement, document.querySelector('main')!].map((e) => e.scrollWidth - e.clientWidth))
        expect(over, s).toEqual([0, 0])
        const cut = await page.locator('main table').evaluateAll((t) => t.map((e) => e.parentElement!.scrollWidth - e.parentElement!.clientWidth).filter((x) => x > 0))
        expect(cut, `cut off tables in ${s}`).toEqual([])
        await page.screenshot({ path: `test-results/shots/${theme}-${w}-${s}.png` })
      }
    })

test('processes can be searched, filtered, sorted and opened', async ({ page }) => {
  await start(page, 'processes')
  const table = page.getByRole('table', { name: 'Processes' })
  await expect(table.locator('tbody tr')).toHaveCount(5)
  expect((await firstCells(page, 'Processes'))[0]).toContain('editor.exe')
  await table.getByRole('button', { name: 'Memory' }).click()
  await table.getByRole('button', { name: 'Name' }).click()
  const names = await firstCells(page, 'Processes')
  expect(names).toEqual([...names].sort((a, b) => a!.localeCompare(b!)))
  await page.getByRole('searchbox').fill('svchost')
  await expect(table.locator('tbody tr')).toHaveCount(1)
  await page.getByRole('searchbox').fill('nothing like this')
  await expect(page.getByText('No process matches these filters.')).toBeVisible()
  await page.getByRole('button', { name: 'Clear filters' }).click()
  await page.getByRole('combobox', { name: 'Show' }).selectOption('network')
  await expect(table.locator('tbody tr')).toHaveCount(1)
  await table.getByText('editor.exe').first().click()
  const d = page.getByRole('dialog', { name: 'editor.exe (PID 20)' })
  await expect(d.getByText('explorer.exe (10)')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(d).toBeHidden()
})

test('chart axes are readable', async ({ page }) => {
  await start(page, 'performance')
  const chart = page.getByRole('img', { name: /^Memory over time/ })
  await expect(chart.getByText('100%', { exact: true })).toBeVisible()
  await expect(chart.getByText(/\.0+%/)).toHaveCount(0)
})

test('the theme switch works and is saved', async ({ page }) => {
  await start(page)
  const theme = () => page.evaluate(() => document.documentElement.dataset.theme)
  expect(await theme()).toBe('dark')
  await page.getByRole('button', { name: 'Use light theme' }).click()
  await expect.poll(theme).toBe('light')
  expect(await calls(page, 'save_settings')).toMatchObject([{ settings: { theme: 'light' } }])
})

test('notifications open their finding and become read', async ({ page }) => {
  await start(page)
  await page.getByRole('button', { name: 'Notifications, 1 unread' }).click()
  await page.getByRole('dialog', { name: 'Notifications' }).getByText('7-Zip has a known vulnerability').click()
  await expect(page.getByRole('heading', { name: 'From your notification' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Notifications', exact: true })).toBeVisible()
})

test('cleanup needs a preview and a confirmation', async ({ page }) => {
  await start(page, 'storage')
  await page.getByRole('tab', { name: 'Cleanup' }).click()
  await page.getByRole('checkbox', { name: /Example Browser cache/ }).check()
  await page.getByRole('button', { name: /^Review/ }).click()
  const d = page.getByRole('dialog', { name: 'Review cleanup' })
  await expect(d.getByRole('list', { name: 'Files in this cleanup' })).toContainText('data_1')
  await expect(d.getByRole('button', { name: /quarantine$/ })).toBeDisabled()
  await d.getByRole('button', { name: 'Cancel' }).click()
  await expect(d).toBeHidden()
  expect(await calls(page, 'cleanup_execute')).toEqual([])
})

test('quarantined files can be restored, and are only deleted after a second question', async ({ page }) => {
  await start(page, 'storage')
  await page.getByRole('tab', { name: /Quarantine/ }).click()
  await page.getByRole('checkbox', { name: /Select C:/ }).check()
  await page.getByRole('button', { name: 'Delete permanently' }).click()
  const d = page.getByRole('dialog', { name: 'Delete permanently?' })
  await expect(d).toContainText('cannot be restored')
  await d.getByRole('button', { name: 'Cancel' }).click()
  expect(await calls(page, 'quarantine_purge')).toEqual([])
  await page.getByRole('button', { name: 'Restore', exact: true }).click()
  await expect(page.getByText('1 file (5.0 MB) restored.')).toBeVisible()
  expect(await calls(page, 'quarantine_restore')).toEqual([{ ids: ['q1'] }])
})

test('folders can be explored and left again', async ({ page }) => {
  await start(page, 'storage')
  const list = page.getByRole('list', { name: 'Folders by size' })
  await list.getByRole('button', { name: /Videos/ }).click()
  await expect(list.getByRole('button', { name: /Trips/ })).toBeVisible()
  await page.getByRole('navigation', { name: 'Folder path' }).getByRole('button', { name: 'test' }).click()
  await expect(list.getByRole('button', { name: /Documents/ })).toBeVisible()
})

test('software shows its version, update and honest coverage', async ({ page }) => {
  await start(page, 'software')
  const table = page.getByRole('table', { name: 'Installed software' })
  await expect(table.locator('tbody tr')).toHaveCount(2)
  await expect(table.getByRole('row', { name: /Text Editor/ })).toContainText('Not matched to the database')
  await table.getByText('7-Zip').click()
  await expect(page.getByRole('dialog', { name: '7-Zip' })).toContainText('winget upgrade --id 7zip.7zip --exact')
  await page.goto('/#/vulnerabilities')
  await page.getByText('CVE-2099-0001').click()
  await expect(page.getByRole('dialog')).toContainText('Name and publisher match.')
})

test('findings can be dismissed and found again', async ({ page }) => {
  await start(page, 'investigations')
  await page.getByRole('searchbox').fill('CPU')
  const row = page.getByRole('button', { name: /CPU use is high/ })
  await row.click()
  await page.getByRole('button', { name: 'Dismiss' }).click()
  await expect(page.getByText('No findings match.')).toBeVisible()
  await page.getByLabel('Status').selectOption('dismissed')
  await expect(row).toBeVisible()
})

test('a report is created in the chosen format', async ({ page }) => {
  await start(page, 'reports')
  await page.getByLabel('Format').selectOption('json')
  await page.getByLabel('Period').selectOption('168')
  await page.getByRole('button', { name: 'Create report' }).click()
  await expect(page.getByText('Sentinel report 1.html')).toBeVisible()
  expect(await calls(page, 'export_report')).toEqual([{ hours: 168, format: 'json' }])
})

test('Overview cards can be hidden', async ({ page }) => {
  await start(page)
  await expect(page.getByRole('heading', { name: 'Recent events' })).toBeVisible()
  await page.getByRole('button', { name: 'Customize' }).click()
  await page.getByRole('checkbox', { name: 'Recent events' }).uncheck()
  await page.getByRole('button', { name: 'Done' }).click()
  await expect(page.getByRole('heading', { name: 'Recent events' })).toBeHidden()
})

test('a failed command is shown and an empty computer is explained', async ({ page }) => {
  await start(page, 'network', (a) => void (a.connections = []))
  await expect(page.getByText('No connections are open.')).toBeVisible()
  await page.evaluate(() => void (window.__backend.failing.export_report = 'The folder is not writable'))
  await page.goto('/#/reports')
  await page.getByRole('button', { name: 'Create report' }).click()
  await expect(page.getByRole('alert')).toContainText('The folder is not writable')
})

test('the question about updates fits a small window', async ({ page }) => {
  await page.setViewportSize({ width: 760, height: 560 })
  await start(page, 'overview', (a) => {
    a.settings = { ...a.settings, checkForUpdates: null }
  })
  await expect(page.getByRole('button', { name: 'Yes, check daily' })).toBeVisible()
  await page.screenshot({ path: 'test-results/shots/update-question.png' })
})

test('the notice of a new version fits a small window and leads to the settings', async ({ page }) => {
  await page.setViewportSize({ width: 760, height: 560 })
  await start(page, 'settings?section=updates', (a) => {
    a.sentinel_update = { current: '1.0.0', latest: '1.2.0', available: true, checked: Date.now() }
  })
  await expect(page.getByText('Sentinel 1.2.0 is available')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Check for updates' })).toBeInViewport()
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  await page.screenshot({ path: 'test-results/shots/update-available.png' })
})

test('every view inside the new sections fits a small window', async ({ page }) => {
  await page.setViewportSize({ width: 760, height: 560 })
  await start(page)
  for (const s of ['actions', 'health', 'vulnerabilities', 'startup', 'software']) {
    await page.goto(`/#/${s}`)
    const tabs = page.getByRole('main').getByRole('tab')
    await expect(tabs.first()).toBeVisible()
    for (let i = 0; i < (await tabs.count()); i++) {
      await tabs.nth(i).click()
      await page.waitForTimeout(100)
      expect(await page.evaluate(() => document.querySelector('main')!.scrollWidth - document.querySelector('main')!.clientWidth), `${s} ${i}`).toBe(0)
      await page.screenshot({ path: `test-results/shots/view-${s}-${i}.png` })
    }
  }
})

test('a firewall rule is described before it is created', async ({ page }) => {
  await start(page, 'firewall')
  await page.getByRole('button', { name: 'Block a program or address' }).click()
  const d = page.getByRole('dialog', { name: 'Block a program or an address' })
  await expect(d.getByRole('button', { name: 'Preview' })).toBeDisabled()
  await d.getByLabel('Address').fill('203.0.113.7')
  await d.getByRole('button', { name: 'Preview' }).click()
  expect(await calls(page, 'action_prepare')).toEqual([{ request: { action: 'firewall.block', program: null, address: '203.0.113.7', outbound: true }, finding: null }])
  expect(await calls(page, 'action_confirm')).toEqual([])
  await page.screenshot({ path: 'test-results/shots/action-dialog.png' })
})

test('a snapshot is compared and a switch can be put back', async ({ page }) => {
  await start(page, 'snapshots')
  await page.getByLabel('Compare Before the update with').selectOption('now')
  await expect(page.getByRole('list', { name: 'Differences' }).getByRole('listitem')).toHaveCount(2)
  await page.getByRole('button', { name: 'Put back' }).click()
  expect(await calls(page, 'action_prepare')).toMatchObject([{ request: { action: 'startup.set', enabled: false } }])
})
