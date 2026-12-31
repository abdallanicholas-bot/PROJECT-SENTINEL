import { useEffect } from 'react'
import { api } from '../lib/api'
import { ago } from '../lib/format'
import { go, useAction, type Query } from '../lib/hooks'
import type { Notification } from '../lib/types'
import { Button, Dialog, Notice, SeverityIcon, State } from './ui'

export function NotificationCenter({ query, onClose, onPreferences }: { query: Query<Notification[]>; onClose: () => void; onPreferences: () => void }) {
  const { reload } = query
  const { busy, error, run } = useAction()
  // Opening the list is what marks it as read; the new ones stay highlighted until it closes.
  useEffect(() => () => void api.markNotificationsRead().then(reload, () => {}), [reload])
  return (
    <Dialog
      side
      title="Notifications"
      onClose={onClose}
      footer={
        <>
          <Button onClick={onPreferences}>Preferences</Button>
          <Button
            busy={!!busy}
            disabled={!query.data?.length}
            onClick={() =>
              run('clear', async () => {
                await api.clearNotifications()
                await reload()
              })
            }
          >
            Clear all
          </Button>
        </>
      }
    >
      {error && <Notice tone="error">{error}</Notice>}
      <State query={query} empty="No notifications. Sentinel notifies you when a new finding reaches the severity you chose.">
        <ul>
          {query.data?.map((n) => (
            <li key={n.id} className="border-b border-line/60 last:border-0">
              <button
                type="button"
                onClick={() => {
                  onClose()
                  // Only the notice about a new version of Sentinel belongs to no finding.
                  if (n.findingId?.startsWith('rule:')) go('actions', { tab: 'rules' })
                  else if (n.findingId) go('investigations', { finding: n.findingId })
                  else go('settings', { section: 'updates' })
                }}
                className={`flex w-full gap-3 rounded px-1 py-2.5 text-left hover:bg-raised ${n.read ? 'text-muted' : ''}`}
              >
                <span className="mt-0.5">
                  <SeverityIcon severity={n.severity} />
                </span>
                <span className="min-w-0 flex-1 text-[13px]">
                  <span className="flex justify-between gap-3">
                    <span className="font-medium">{n.title}</span>
                    <span className="shrink-0 text-xs text-muted">{n.read ? ago(n.ts) : `New, ${ago(n.ts).toLowerCase()}`}</span>
                  </span>
                  <span className="block text-xs text-muted">{n.body}</span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      </State>
    </Dialog>
  )
}
