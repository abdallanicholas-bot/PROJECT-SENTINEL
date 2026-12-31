import type { Answers } from './fixtures'

export interface TestBackend {
  answers: Answers
  /** Commands that should fail, with their message. */
  failing: Record<string, string>
  calls: { cmd: string; args: Record<string, unknown> }[]
  emit: (event: string, payload?: unknown) => void
}

declare global {
  interface Window {
    __backend: TestBackend
  }
}

/**
 * Stands in for the Rust side in interface tests. It must not use anything outside its own body,
 * because Playwright sends its source text to the page.
 */
export function installBackend(answers: Answers) {
  const callbacks = new Map<number, (payload: unknown) => void>()
  const listeners: { event: string; id: number }[] = []
  let next = 1
  const backend: TestBackend = {
    answers,
    failing: {},
    calls: [],
    emit: (event, payload = null) => listeners.filter((l) => l.event === event).forEach((l) => callbacks.get(l.id)?.({ event, id: l.id, payload })),
  }
  window.__backend = backend
  const w = window as unknown as Record<string, unknown>
  w.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener: (_: string, id: number) => callbacks.delete(id) }
  w.__TAURI_INTERNALS__ = {
    metadata: { currentWindow: { label: 'main' }, currentWebview: { label: 'main', windowLabel: 'main' } },
    transformCallback: (f: (payload: unknown) => void) => {
      callbacks.set(next, f)
      return next++
    },
    unregisterCallback: (id: number) => callbacks.delete(id),
    invoke: async (cmd: string, args: Record<string, unknown> = {}) => {
      if (cmd === 'plugin:event|listen') {
        listeners.push({ event: args.event as string, id: args.handler as number })
        return args.handler
      }
      if (cmd.startsWith('plugin:')) return null
      backend.calls.push({ cmd, args })
      if (backend.failing[cmd]) throw { code: 'unavailable', message: backend.failing[cmd] }
      if (!(cmd in backend.answers)) throw { code: 'missing', message: `The test backend has no answer for ${cmd}` }
      const a = backend.answers
      if (cmd === 'save_settings') a.settings = args.settings as Answers['settings']
      if (cmd === 'save_settings') return a.settings
      if (cmd === 'set_finding_status') a.findings = a.findings.map((f) => (f.id === args.id ? { ...f, status: args.status as typeof f.status } : f))
      if (cmd === 'set_finding_status') a.action_center.findings = a.action_center.findings.map((f) => (f.id === args.id ? { ...f, status: args.status as typeof f.status } : f))
      if (cmd === 'review_finding') a.action_center.findings = a.action_center.findings.map((f) => (f.id === args.id ? { ...f, review: args.review as typeof f.review } : f))
      if (cmd === 'save_rules') a.rules = args.rules as typeof a.rules
      if (cmd === 'mark_notifications_read') a.notifications = a.notifications.map((n) => ({ ...n, read: true }))
      if (cmd === 'clear_notifications') a.notifications = []
      if (cmd === 'quarantine_restore' || cmd === 'quarantine_purge') a.quarantine = { size: 0, expired: 0, items: [] }
      const out = structuredClone(a[cmd as keyof Answers])
      if (cmd === 'set_finding_status' || cmd === 'review_finding') setTimeout(() => backend.emit('findings'))
      return out
    },
  }
}
