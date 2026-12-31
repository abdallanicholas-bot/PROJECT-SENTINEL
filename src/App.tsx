import {
  Activity,
  Bell,
  BrickWall,
  Bug,
  Camera,
  FileText,
  Gauge,
  HardDrive,
  HeartPulse,
  LayoutDashboard,
  ListTodo,
  ListTree,
  Moon,
  Network,
  Package,
  Power,
  SearchCheck,
  Settings as Cog,
  ShieldCheck,
  Sun,
  type LucideIcon,
} from 'lucide-react'
import { Component, Fragment, useCallback, useEffect, useMemo, useState, type ComponentType, type ErrorInfo, type ReactNode } from 'react'
import { ActionProvider } from './components/ActionDialog'
import { NotificationCenter } from './components/Notifications'
import { UpdateBanner } from './components/SentinelUpdate'
import { Button, Notice } from './components/ui'
import { api, errorText, hasBackend } from './lib/api'
import { go, useQuery, useRoute } from './lib/hooks'
import { SYSTEM, WINDOWS } from './lib/platform'
import { AppContext } from './lib/settings'
import type { Settings } from './lib/types'
import { ActionCenter } from './pages/ActionCenter'
import { Firewall } from './pages/Firewall'
import { Health } from './pages/Health'
import { Investigations } from './pages/Investigations'
import { NetworkActivity } from './pages/NetworkActivity'
import { Overview } from './pages/Overview'
import { Performance } from './pages/Performance'
import { Processes } from './pages/Processes'
import { Reports } from './pages/Reports'
import { Security } from './pages/Security'
import { SettingsPage } from './pages/Settings'
import { Snapshots } from './pages/Snapshots'
import { Software } from './pages/Software'
import { Startup } from './pages/Startup'
import { Storage } from './pages/Storage'
import { Vulnerabilities } from './pages/Vulnerabilities'

type Section = { id: string; label: string; icon: LucideIcon; group?: string; page: ComponentType<{ params: URLSearchParams }> }
const ALL: Section[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard, page: Overview },
  { id: 'actions', label: 'Action Center', icon: ListTodo, page: ActionCenter },
  { id: 'performance', label: 'Performance', icon: Gauge, group: 'Monitor', page: Performance },
  { id: 'processes', label: 'Processes', icon: ListTree, page: Processes },
  { id: 'health', label: 'System Health', icon: HeartPulse, page: Health },
  { id: 'security', label: 'Application Security', icon: ShieldCheck, group: 'Protect', page: Security },
  { id: 'network', label: 'Network Activity', icon: Network, page: NetworkActivity },
  { id: 'firewall', label: 'Firewall Management', icon: BrickWall, page: Firewall },
  { id: 'vulnerabilities', label: 'Vulnerabilities', icon: Bug, page: Vulnerabilities },
  { id: 'startup', label: 'Startup Manager', icon: Power, group: 'Maintain', page: Startup },
  { id: 'software', label: 'Software Management', icon: Package, page: Software },
  { id: 'storage', label: 'Storage & Cleanup', icon: HardDrive, page: Storage },
  { id: 'snapshots', label: 'System Snapshots', icon: Camera, page: Snapshots },
  { id: 'investigations', label: 'Investigations', icon: SearchCheck, group: 'Understand', page: Investigations },
  { id: 'reports', label: 'Reports', icon: FileText, page: Reports },
  { id: 'settings', label: 'Settings', icon: Cog, page: SettingsPage },
]
export const PAGES = ALL.filter((p) => WINDOWS || p.id !== 'firewall')

class PageBoundary extends Component<{ children: ReactNode }, { error?: string }> {
  state: { error?: string } = {}
  static getDerivedStateFromError = (e: unknown) => ({ error: errorText(e) })
  componentDidCatch(e: Error, info: ErrorInfo) {
    console.error(e, info.componentStack)
  }
  render() {
    if (!this.state.error) return this.props.children
    return (
      <div className="p-5">
        <Notice tone="error" action={<Button onClick={() => this.setState({ error: undefined })}>Try again</Button>}>
          This page could not be shown: {this.state.error}
        </Notice>
      </div>
    )
  }
}

function useTheme(theme: Settings['theme'] | undefined) {
  const query = '(prefers-color-scheme: light)'
  const [light, setLight] = useState(() => window.matchMedia(query).matches)
  useEffect(() => {
    const m = window.matchMedia(query)
    const f = () => setLight(m.matches)
    m.addEventListener('change', f)
    return () => m.removeEventListener('change', f)
  }, [])
  const shown = theme === 'light' || (theme === 'system' && light) ? 'light' : 'dark'
  useEffect(() => {
    document.documentElement.dataset.theme = shown
  }, [shown])
  return shown
}

const Message = ({ title, children }: { title: string; children: ReactNode }) => (
  <main className="flex h-full items-center justify-center p-6">
    <div className="max-w-lg space-y-3">
      <h1 className="text-lg font-semibold">{title}</h1>
      <div className="space-y-3 text-[13px] text-muted">{children}</div>
    </div>
  </main>
)

export function App() {
  if (!hasBackend())
    return (
      <Message title={`Open Project Sentinel from the ${WINDOWS ? 'Start menu' : SYSTEM === 'macOS' ? 'Applications folder' : 'application menu'}`}>
        <p>This page is the interface of the desktop application. A web browser cannot read what {SYSTEM} is doing, so there is nothing to show here.</p>
      </Message>
    )
  return <Shell />
}

function Shell() {
  const { page, params } = useRoute()
  const info = useQuery('info', api.appInfo)
  const settings = useQuery('settings', api.settings)
  const [saved, setSaved] = useState<Settings>()
  const [bell, setBell] = useState(false)
  const notes = useQuery('notifications', api.notifications, { on: ['notification'] })
  const current = saved ?? settings.data
  const theme = useTheme(current?.theme)

  const save = useCallback(
    async (change: Partial<Settings>) => {
      if (current) setSaved(await api.saveSettings({ ...current, ...change }))
    },
    [current],
  )
  const context = useMemo(() => (current && info.data ? { settings: current, info: info.data, save } : null), [current, info.data, save])
  const failure = info.data?.startupError ?? info.error ?? settings.error

  if (failure)
    return (
      <Message title="Sentinel's monitoring could not start">
        <Notice tone="error">{failure}</Notice>
        {info.data && <p className="break-words">Its data is stored in {info.data.dataDir}. Close other copies of Sentinel and check that this folder can be written to, then start Sentinel again.</p>}
      </Message>
    )
  if (!context) return <Message title="Starting">Connecting to Sentinel's monitoring engine.</Message>

  const { page: Current, id } = PAGES.find((p) => p.id === page) ?? PAGES[0]
  const unread = notes.data?.filter((n) => !n.read).length ?? 0
  return (
    <AppContext value={context}>
      <ActionProvider>
        <div className="grid h-full grid-cols-[auto_1fr]">
          <nav aria-label="Sections" className="flex w-60 flex-col border-r border-line bg-surface p-2.5 max-lg:w-14">
            <div className="flex items-center gap-2 px-2 pt-1.5 pb-4">
              <Activity size={20} className="shrink-0 text-accent" aria-hidden />
              <span className="font-semibold max-lg:sr-only">Project Sentinel</span>
            </div>
            <ul className="min-h-0 flex-1 space-y-0.5 overflow-y-auto">
              {PAGES.map(({ id: p, label, icon: Icon, group }) => (
                <Fragment key={p}>
                  {group && (
                    <li role="presentation" className="px-2.5 pt-3 pb-1 text-xs text-muted max-lg:mx-2 max-lg:mt-2 max-lg:border-t max-lg:border-line max-lg:p-0 max-lg:pt-2">
                      <span className="max-lg:sr-only">{group}</span>
                    </li>
                  )}
                  <li>
                    <a
                      href={`#/${p}`}
                      title={label}
                      aria-current={p === id ? 'page' : undefined}
                      className={`flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[13px] ${p === id ? 'bg-raised font-medium' : 'text-muted hover:bg-raised/60 hover:text-ink'}`}
                    >
                      <Icon size={17} aria-hidden className={`shrink-0 ${p === id ? 'text-accent' : ''}`} />
                      <span className="max-lg:sr-only">{label}</span>
                    </a>
                  </li>
                </Fragment>
              ))}
            </ul>
            <div className="flex gap-1 border-t border-line pt-2 max-lg:flex-col">
              <button
                type="button"
                onClick={() => setBell(true)}
                aria-label={unread ? `Notifications, ${unread} unread` : 'Notifications'}
                title="Notifications"
                className="relative flex flex-1 items-center justify-center rounded-md p-2 text-muted hover:bg-raised hover:text-ink"
              >
                <Bell size={17} aria-hidden />
                {unread > 0 && <span className="absolute top-1 ml-5 min-w-4 rounded-full bg-accent px-1 text-center text-[10px] leading-4 font-semibold text-on-accent">{unread > 99 ? '99+' : unread}</span>}
              </button>
              <button
                type="button"
                onClick={() => void save({ theme: theme === 'dark' ? 'light' : 'dark' })}
                aria-label={theme === 'dark' ? 'Use light theme' : 'Use dark theme'}
                title={theme === 'dark' ? 'Use light theme' : 'Use dark theme'}
                className="flex flex-1 items-center justify-center rounded-md p-2 text-muted hover:bg-raised hover:text-ink"
              >
                {theme === 'dark' ? <Sun size={17} aria-hidden /> : <Moon size={17} aria-hidden />}
              </button>
            </div>
          </nav>
          <main key={id} className="min-h-0 min-w-0 overflow-y-auto">
            <UpdateBanner />
            <PageBoundary>
              <Current params={params} />
            </PageBoundary>
          </main>
        </div>
        {bell && (
          <NotificationCenter
            query={notes}
            onClose={() => setBell(false)}
            onPreferences={() => {
              setBell(false)
              go('settings', { section: 'notifications' })
            }}
          />
        )}
      </ActionProvider>
    </AppContext>
  )
}
