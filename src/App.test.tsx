import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it, vi } from 'vitest'
import { App, PAGES } from './App'
import { installBackend } from './test/backend'
import { answers } from './test/fixtures'

const sent = (cmd: string) => window.__backend.calls.filter((c) => c.cmd === cmd).map((c) => c.args)
const open = async (hash = '') => {
  window.location.hash = hash
  render(<App />)
  await screen.findByRole('navigation', { name: 'Sections' })
}

beforeEach(() => installBackend(answers()))

it('explains itself in an ordinary browser instead of showing invented values', () => {
  delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__
  render(<App />)
  expect(screen.getByRole('heading')).toHaveTextContent('Open Project Sentinel from the Start menu')
})

it('shows why monitoring could not start', async () => {
  window.__backend.answers.app_info.startupError = 'the database is locked'
  render(<App />)
  expect(await screen.findByRole('alert')).toHaveTextContent('the database is locked')
})

it.each(PAGES.map((p) => [p.id, p.label]))('opens the %s page', async (id, label) => {
  const error = vi.spyOn(console, 'error')
  await open(`/${id}`)
  expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(label)
  expect(screen.getByRole('link', { current: 'page' })).toHaveTextContent(label)
  await act(() => new Promise((r) => setTimeout(r, 20)))
  expect(screen.queryByRole('alert')).toBeNull()
  expect(error).not.toHaveBeenCalled()
})

it('sends exactly the reviewed plan after confirmation', async () => {
  const u = userEvent.setup()
  await open('/storage')
  await u.click(await screen.findByRole('tab', { name: 'Cleanup' }))
  expect(await screen.findByRole('checkbox', { name: /Chat cache/ })).toBeDisabled()
  const review = screen.getByRole('button', { name: /^Review/ })
  expect(review).toBeDisabled()
  await u.click(screen.getByRole('checkbox', { name: /Example Browser cache/ }))
  await u.click(review)
  const d = within(await screen.findByRole('dialog', { name: 'Review cleanup' }))
  expect(sent('cleanup_plan')).toEqual([{ rules: ['browser-cache'] }])
  const go = d.getByRole('button', { name: 'Move 1 file to quarantine' })
  expect(go).toBeDisabled()
  await u.click(d.getByRole('checkbox', { name: /I have reviewed/ }))
  await u.click(go)
  expect(sent('cleanup_execute')).toEqual([{ confirmation: { planId: 'plan-1', confirmed: true, fileCount: 1, totalSize: 5 * 1024 ** 2, allowPermanent: false } }])
  expect(await screen.findByText(/moved to quarantine\./)).toBeInTheDocument()
})

it('asks a second time before a deletion that cannot be undone', async () => {
  window.__backend.answers.cleanup_plan.permanentReason = 'These files do not fit in quarantine.'
  const u = userEvent.setup()
  await open('/storage')
  await u.click(await screen.findByRole('tab', { name: 'Cleanup' }))
  await u.click(await screen.findByRole('checkbox', { name: /Example Browser cache/ }))
  await u.click(screen.getByRole('button', { name: /^Review/ }))
  const d = within(await screen.findByRole('dialog', { name: 'Review permanent deletion' }))
  await u.click(d.getByRole('checkbox', { name: /I have reviewed/ }))
  expect(d.getByRole('button', { name: /permanently$/ })).toBeDisabled()
  await u.click(d.getByRole('checkbox', { name: /cannot be restored/ }))
  expect(d.getByRole('button', { name: /permanently$/ })).toBeEnabled()
  await u.click(d.getByRole('button', { name: 'Cancel' }))
  expect(sent('cleanup_execute')).toEqual([])
})

it('keeps the last data visible when a source fails, and recovers', async () => {
  const u = userEvent.setup()
  await open('/processes')
  expect(await screen.findByText('explorer.exe')).toBeInTheDocument()
  window.__backend.failing.processes = 'Access was denied'
  act(() => window.__backend.emit('processes'))
  expect(await screen.findByRole('alert')).toHaveTextContent('Access was denied The last available data is shown.')
  expect(screen.getByText('explorer.exe')).toBeInTheDocument()
  delete window.__backend.failing.processes
  await u.click(screen.getByRole('button', { name: 'Try again' }))
  await vi.waitFor(() => expect(screen.queryByRole('alert')).toBeNull())
})

it('does not claim that updates were checked when they were not', async () => {
  window.__backend.answers.vulnerabilities.lastUpdateCheck = null
  await open('/software')
  expect(await screen.findByRole('row', { name: /Text Editor/ })).toHaveTextContent('Not checked')
  expect(screen.queryByText('None listed')).toBeNull()
})

it('asks once whether to look for new versions of Sentinel', async () => {
  window.__backend.answers.settings.checkForUpdates = null
  await open('/overview')
  expect(sent('check_sentinel_update')).toHaveLength(0)
  await userEvent.click(await screen.findByRole('button', { name: 'Yes, check daily' }))
  await waitFor(() => expect(screen.queryByText(/Tell you when a new version/)).toBeNull())
  expect(window.__backend.answers.settings.checkForUpdates).toBe(true)
  expect(sent('check_sentinel_update')).toHaveLength(1)
})

it('offers a new version of Sentinel without installing it', async () => {
  window.__backend.answers.sentinel_update = { current: '1.0.0', latest: '1.2.0', available: true, checked: Date.now() }
  await open('/overview')
  expect(await screen.findByText('Sentinel 1.2.0 is available')).toBeVisible()
  await userEvent.click(screen.getByRole('button', { name: 'Download' }))
  expect(sent('open_web')[0].url).toBe('https://github.com/abdallanicholas-bot/PROJECT-SENTINEL/releases/latest/download/Project-Sentinel-Setup.exe')
  await userEvent.click(screen.getByRole('button', { name: 'Not now' }))
  expect(screen.queryByText('Sentinel 1.2.0 is available')).toBeNull()
})

it('checks for new versions from Settings', async () => {
  window.__backend.failing.check_sentinel_update = 'The connection failed'
  await open('/settings')
  await userEvent.click(await screen.findByRole('button', { name: 'Check for updates' }))
  expect(await screen.findByText('The connection failed')).toBeVisible()
  expect(screen.getByText(/You have the newest version/)).toBeVisible()
})

it('needs consent before anything goes online', async () => {
  const u = userEvent.setup()
  await open('/software')
  expect(screen.queryByRole('button', { name: 'Check for updates' })).toBeNull()
  await u.click(await screen.findByRole('button', { name: 'Turn on' }))
  await u.click(await screen.findByRole('button', { name: 'Check for updates' }))
  expect(await screen.findByText('Windows Package Manager lists 1 update.')).toBeInTheDocument()
  expect(sent('save_settings')[0]).toMatchObject({ settings: { onlineLookups: true } })
})

it('rejects settings outside their range without sending them', async () => {
  const u = userEvent.setup()
  await open('/settings')
  const f = await screen.findByRole('spinbutton', { name: /Keep history for/ })
  await u.clear(f)
  await u.type(f, '0')
  await u.tab()
  expect(screen.getByRole('alert')).toHaveTextContent('Enter a number from 1 to 365.')
  expect(sent('save_settings')).toEqual([])
  await u.clear(f)
  await u.type(f, '30{Enter}')
  expect(sent('save_settings')).toMatchObject([{ settings: { retentionDays: 30 } }])
})

it('runs an action only after its preview was read and confirmed', async () => {
  const u = userEvent.setup()
  await open('/actions')
  await u.click(await screen.findByRole('button', { name: /7-Zip has a known vulnerability/ }))
  await u.click(screen.getByRole('button', { name: 'Update to 24.09' }))
  const d = within(await screen.findByRole('dialog', { name: 'Update 7-Zip' }))
  expect(sent('action_prepare')).toEqual([{ request: { action: 'software.update', appKey: 'desktop:7-zip', version: '24.09' }, finding: 'vuln:desktop:7-zip' }])
  expect(d.getByText('Close 7-Zip first.')).toBeVisible()
  expect(d.getByText(/administrator rights for this one change/)).toBeVisible()
  const go = d.getByRole('button', { name: 'Update 7-Zip' })
  expect(go).toBeDisabled()
  await u.click(d.getByRole('checkbox', { name: 'I understand what will happen' }))
  await u.click(go)
  expect(sent('action_confirm')).toEqual([{ consent: { token: 't1', understood: true, typed: '' } }])
  expect(await d.findByText(/Version 24.09 is installed now/)).toBeVisible()
})

it('takes a preview back when it is closed', async () => {
  const u = userEvent.setup()
  await open('/software?app=desktop:7-zip')
  await u.click(await screen.findByRole('button', { name: 'Uninstall' }))
  await u.click(within(await screen.findByRole('dialog', { name: 'Update 7-Zip' })).getByRole('button', { name: 'Cancel' }))
  expect(sent('action_cancel')).toEqual([{ token: 't1' }])
  expect(sent('action_confirm')).toEqual([])
})

it('needs the exact phrase for the riskiest actions', async () => {
  Object.assign(window.__backend.answers.action_prepare, { title: 'Force editor.exe to end', confirm: 'type', phrase: 'editor.exe' })
  const u = userEvent.setup()
  await open('/processes?pid=20')
  await u.click(await screen.findByRole('button', { name: 'Force to end' }))
  const d = within(await screen.findByRole('dialog', { name: 'Force editor.exe to end' }))
  await u.click(d.getByRole('checkbox', { name: 'I understand what will happen' }))
  await u.type(d.getByRole('textbox'), 'editor')
  expect(d.getByRole('button', { name: 'Force editor.exe to end' })).toBeDisabled()
  await u.type(d.getByRole('textbox'), '.exe')
  expect(d.getByRole('button', { name: 'Force editor.exe to end' })).toBeEnabled()
})

it('explains a refused action and offers no way to run it', async () => {
  Object.assign(window.__backend.answers.action_prepare, { title: 'End editor.exe', refused: 'Windows needs this process.' })
  const u = userEvent.setup()
  await open('/processes?pid=20')
  await u.click(await screen.findByRole('button', { name: 'Ask to close' }))
  const d = within(await screen.findByRole('dialog', { name: 'End editor.exe' }))
  expect(d.getByText('Windows needs this process.')).toBeVisible()
  expect(d.getAllByRole('button').map((b) => b.textContent).join()).not.toContain('End editor.exe')
})

it('undoes a change from the history through the same preview', async () => {
  const u = userEvent.setup()
  await open('/actions?tab=history')
  await u.click(await screen.findByRole('row', { name: /Stop Helper at startup/ }))
  await u.click(screen.getByRole('button', { name: 'Undo' }))
  await u.click(within(await screen.findByRole('dialog', { name: 'Allow Helper at startup' })).getByRole('button', { name: 'Allow Helper at startup' }))
  expect(sent('action_prepare_undo')).toEqual([{ id: 'a1' }])
  expect(sent('action_confirm')).toHaveLength(1)
})

it('shows the diagnostic file before it is written', async () => {
  const u = userEvent.setup()
  await open('/settings')
  await u.click(await screen.findByRole('button', { name: 'Show contents' }))
  const d = within(await screen.findByRole('dialog', { name: 'Diagnostic file' }))
  expect(d.getByText(/cpu open/)).toBeVisible()
  expect(sent('export_diagnostics')).toEqual([])
  await u.click(d.getByRole('button', { name: 'Save this file' }))
  expect(sent('export_diagnostics')).toHaveLength(1)
})

it('saves a changed rule with its other values', async () => {
  const u = userEvent.setup()
  await open('/actions?tab=rules')
  await u.click(await screen.findByRole('checkbox', { name: 'Low storage' }))
  expect(sent('save_rules')).toMatchObject([{ rules: [{ id: 'storage_free', enabled: false, threshold: 10 }] }])
})
