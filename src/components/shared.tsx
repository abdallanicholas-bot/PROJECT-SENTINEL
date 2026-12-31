import { ExternalLink, FolderOpen } from 'lucide-react'
import { useState } from 'react'
import { api, type SettingsPage } from '../lib/api'
import { bytes, words } from '../lib/format'
import { useAction } from '../lib/hooks'
import { SYSTEM, WINDOWS } from '../lib/platform'
import type { Column } from './Table'
import type { Connection, FileDetails, Signature } from '../lib/types'
import { Button, Facts, Notice, Tag } from './ui'

/** A button for one backend action that shows the error next to it when it fails. */
export function ActionButton({ run: action, children, icon, kind }: { run: () => Promise<unknown>; children: string; icon?: React.ComponentProps<typeof Button>['icon']; kind?: React.ComponentProps<typeof Button>['kind'] }) {
  const { busy, error, run } = useAction()
  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      <Button kind={kind} icon={icon} busy={!!busy} onClick={() => run('go', action)}>
        {children}
      </Button>
      {error && (
        <span role="alert" className="text-xs text-critical">
          {error}
        </span>
      )}
    </span>
  )
}

export const Reveal = ({ path, label = 'Show in folder' }: { path: string; label?: string }) => (
  <ActionButton icon={FolderOpen} run={() => api.reveal(path)}>
    {label}
  </ActionButton>
)

const MAC_SETTINGS: Partial<Record<SettingsPage, string>> = { security: 'Privacy & Security settings', startup: 'Login Items', update: 'Software Update', storage: 'Storage settings', network: 'Network settings' }

/** Opens a page of the system settings. Linux desktops have no common address for theirs, so there is no button. */
export const SystemSettings = ({ page, children }: { page: SettingsPage; children: string }) => {
  const label = WINDOWS ? children : SYSTEM === 'macOS' ? MAC_SETTINGS[page] : undefined
  return label ? (
    <ActionButton icon={ExternalLink} run={() => api.openSettingsPage(page)}>
      {label}
    </ActionButton>
  ) : null
}

export const WebLink = ({ url, children }: { url: string; children: string }) => (
  <ActionButton icon={ExternalLink} run={() => api.openWeb(url)}>
    {children}
  </ActionButton>
)

export const SIGNATURE: Record<Signature['status'], string> = { valid: 'Valid', unsigned: 'Not signed', invalid: 'Invalid', unknown: 'Not checked' }

export function SignatureTag({ signature }: { signature: Signature | null | undefined }) {
  if (!signature || signature.status === 'unknown') return <Tag title={signature?.detail}>Signature not checked</Tag>
  const [tone, text] = { valid: ['good', signature.signer ? `Signed by ${signature.signer}` : 'Valid signature'], unsigned: ['warning', 'Not signed'], invalid: ['critical', 'Invalid signature'] }[signature.status] as ['good' | 'warning' | 'critical', string]
  return (
    <Tag tone={tone} title={signature.detail}>
      {text}
    </Tag>
  )
}

export function FileFacts({ file }: { file: FileDetails }) {
  return (
    <div className="space-y-3">
      <Facts
        items={[
          ['Location', <span key="p" className="font-mono text-xs">{file.path}</span>],
          ['Description', file.description],
          ['Company', file.company],
          ['File version', file.version],
          ['Size', bytes(file.size)],
          ['Signature', <SignatureTag key="s" signature={file.signature} />],
        ]}
      />
      <div className="flex flex-wrap gap-2">
        <Reveal path={file.path} />
        {WINDOWS && <ActionButton run={() => api.fileProperties(file.path)}>File properties</ActionButton>}
      </div>
    </div>
  )
}

const SCOPE: Record<string, string> = { internet: 'Internet', 'local network': 'Local network', multicast: 'Local group', loopback: 'This computer', listening: 'Listening' }
export const scopeLabel = (s: string) => SCOPE[s] ?? words(s)
export const endpoint = (addr: string | null, port: number | null) => (addr ? `${addr.includes(':') ? `[${addr}]` : addr}:${port ?? '*'}` : 'None')

export const connectionColumns: Column<Connection>[] = [
  { key: 'remote', label: 'Remote', value: (c) => c.remoteAddr, render: (c) => (c.remoteAddr ? c.hostname || endpoint(c.remoteAddr, c.remotePort) : 'Waiting for connections') },
  { key: 'protocol', label: 'Protocol', value: (c) => c.protocol },
  { key: 'local', label: 'Local', value: (c) => c.localPort, render: (c) => endpoint(c.localAddr, c.localPort), wide: true },
  { key: 'state', label: 'State', value: (c) => c.state },
  { key: 'scope', label: 'Reaches', value: (c) => scopeLabel(c.scope) },
]

/** Asks the public address registries who runs an address. Needs online lookups. */
export function AddressOwner({ address }: { address: string }) {
  const { busy, error, run } = useAction()
  const [owner, setOwner] = useState<Awaited<ReturnType<typeof api.addressOwner>>>()
  if (owner)
    return (
      <Facts
        items={[
          ['Organization', owner.organization],
          ['Network name', owner.network],
          ['Country', owner.country],
          ['Address range', owner.range],
        ]}
      />
    )
  return (
    <div className="space-y-2">
      <Button busy={!!busy} onClick={async () => setOwner(await run('owner', () => api.addressOwner(address)))}>
        Look up who runs this address
      </Button>
      {error && <Notice tone="error">{error}</Notice>}
    </div>
  )
}
