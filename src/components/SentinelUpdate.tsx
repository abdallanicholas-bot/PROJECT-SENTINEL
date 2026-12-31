import { useState } from 'react'
import { api } from '../lib/api'
import { ago } from '../lib/format'
import { useAction, useQuery } from '../lib/hooks'
import { SYSTEM } from '../lib/platform'
import { useApp } from '../lib/settings'
import { ActionButton, WebLink } from './shared'
import { Button, Card, Checkbox, Notice } from './ui'

const RELEASES = 'https://github.com/abdallanicholas-bot/PROJECT-SENTINEL/releases/latest'
const useUpdate = () => useQuery('sentinel_update', api.sentinelUpdate, { on: ['sentinel_update'] })

const FILES = { Windows: [['Download', 'Setup.exe']], macOS: [['Download', 'Mac.dmg']], Linux: [['Download .deb', 'Linux.deb'], ['Download AppImage', 'Linux.AppImage']] }[SYSTEM]
const HOW = { Windows: 'Open the downloaded file to update.', macOS: 'Quit Sentinel, open the downloaded file and drag Sentinel to Applications.', Linux: 'Install the .deb file, or replace your AppImage with the new one.' }[SYSTEM]

const GetUpdate = () => (
  <span className="flex flex-wrap gap-2">
    {FILES.map(([label, file]) => (
      <WebLink key={file} url={`${RELEASES}/download/Project-Sentinel-${file}`}>
        {label}
      </WebLink>
    ))}
    <WebLink url={RELEASES}>What is new</WebLink>
  </span>
)

/** Asks once whether to look for new versions, and says when there is one. */
export function UpdateBanner() {
  const { settings, save } = useApp()
  const { busy, error, run } = useAction()
  const update = useUpdate()
  const [later, setLater] = useState<string>()
  const u = update.data
  const answer = (yes: boolean) =>
    run(yes ? 'yes' : 'no', async () => {
      await save({ checkForUpdates: yes })
      // Without a connection the daily check tries again, so a failure here is not worth a message.
      if (yes) await api.checkSentinelUpdate().then(update.reload, () => {})
    })

  if (u?.available && u.latest && later !== u.latest)
    return (
      <div className="px-5 pt-4">
        <Notice>
          <p className="font-medium">Sentinel {u.latest} is available</p>
          <p className="mb-2 text-muted">You have version {u.current}. The download opens in your browser. {HOW} Your settings and history stay.</p>
          <span className="flex flex-wrap gap-2">
            <GetUpdate />
            <Button onClick={() => setLater(u.latest!)}>Not now</Button>
          </span>
        </Notice>
      </div>
    )
  if (settings.checkForUpdates !== null) return null
  return (
    <div className="px-5 pt-4">
      <Notice>
        <p className="font-medium">Tell you when a new version of Sentinel is available?</p>
        <p className="mb-2 text-muted">Sentinel would ask GitHub for the newest version number once a day. It sends nothing about you or your software. You can change this in Settings.</p>
        <span className="flex flex-wrap gap-2">
          <Button busy={busy === 'yes'} onClick={() => answer(true)}>
            Yes, check daily
          </Button>
          <Button busy={busy === 'no'} onClick={() => answer(false)}>
            No
          </Button>
        </span>
        {error && <p role="alert" className="mt-2 text-critical">{error}</p>}
      </Notice>
    </div>
  )
}

export function UpdateSettings({ onChange }: { onChange: (v: boolean) => void }) {
  const { settings, info } = useApp()
  const update = useUpdate()
  const u = update.data
  return (
    <Card title="Sentinel updates" note={`You have version ${info.version}.`}>
      <div className="space-y-3">
        <Checkbox checked={settings.checkForUpdates === true} onChange={onChange}>
          Check for new versions daily
          <span className="block text-xs text-muted">Asks GitHub for the newest version number. Sentinel never downloads or installs an update by itself.</span>
        </Checkbox>
        <div className="flex flex-wrap items-center gap-3">
          <ActionButton run={() => api.checkSentinelUpdate().then(update.reload)}>Check for updates</ActionButton>
          {u?.checked && !u.available && <span className="text-xs text-muted">You have the newest version. Checked {ago(u.checked).toLowerCase()}.</span>}
        </div>
        {u?.available && (
          <Notice>
            <p className="mb-2">
              Version {u.latest} is available. {HOW}
            </p>
            <GetUpdate />
          </Notice>
        )}
      </div>
    </Card>
  )
}
