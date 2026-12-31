import { AlertTriangle, CheckCircle2, ChevronDown, CircleAlert, Info, Loader2, OctagonAlert, Search, X, type LucideIcon } from 'lucide-react'
import { useEffect, useId, useRef, type ButtonHTMLAttributes, type ReactNode } from 'react'
import type { Severity } from '../lib/types'
import { words } from '../lib/format'

const cx = (...c: (string | false | undefined)[]) => c.filter(Boolean).join(' ')

export function Button({ kind = 'plain', busy, icon: Icon, children, className, ...rest }: { kind?: 'primary' | 'plain' | 'quiet' | 'danger'; busy?: boolean; icon?: LucideIcon } & ButtonHTMLAttributes<HTMLButtonElement>) {
  const look = {
    primary: 'bg-accent text-on-accent hover:brightness-110 font-medium',
    plain: 'border border-line bg-raised hover:border-muted',
    quiet: 'text-muted hover:bg-raised hover:text-ink',
    danger: 'border border-critical text-critical hover:bg-critical/10 font-medium',
  }[kind]
  const I = busy ? Loader2 : Icon
  return (
    <button type="button" {...rest} disabled={rest.disabled || busy} className={cx('inline-flex items-center justify-center gap-1.5 rounded-md px-3 py-1.5 text-[13px] whitespace-nowrap disabled:cursor-not-allowed disabled:opacity-50', look, className)}>
      {I && <I size={15} aria-hidden className={cx('shrink-0', busy && 'animate-spin')} />}
      {children}
    </button>
  )
}

export function Card({ title, note, actions, children, className }: { title?: string; note?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string }) {
  const id = useId()
  return (
    <section aria-labelledby={title ? id : undefined} className={cx('min-w-0 rounded-lg border border-line bg-surface p-4', className)}>
      {(title || actions) && (
        <header className="mb-3 flex flex-wrap items-start justify-between gap-2">
          <div className="min-w-0 grow basis-60">
            {title && (
              <h2 id={id} className="text-[15px] font-semibold">
                {title}
              </h2>
            )}
            {note && <p className="mt-0.5 text-xs text-muted">{note}</p>}
          </div>
          {actions && <div className="flex min-w-0 flex-wrap items-center gap-2">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  )
}

export function Page({ title, intro, actions, children }: { title: string; intro?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  return (
    <div className="mx-auto flex max-w-[1500px] flex-col gap-4 p-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">{title}</h1>
          {intro && <p className="mt-1 max-w-[75ch] text-[13px] text-muted">{intro}</p>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </header>
      {children}
    </div>
  )
}

const SEVERITY: Record<Severity, { icon: LucideIcon; color: string }> = {
  critical: { icon: OctagonAlert, color: 'text-critical' },
  high: { icon: AlertTriangle, color: 'text-serious' },
  medium: { icon: CircleAlert, color: 'text-warning' },
  low: { icon: Info, color: 'text-accent' },
  info: { icon: Info, color: 'text-muted' },
}

export function SeverityIcon({ severity, size = 16 }: { severity: Severity; size?: number }) {
  const { icon: I, color } = SEVERITY[severity]
  return <I size={size} className={cx('shrink-0', color)} aria-label={`${words(severity)} severity`} role="img" />
}

export function SeverityLabel({ severity }: { severity: Severity }) {
  const { icon: I, color } = SEVERITY[severity]
  return (
    <span className="inline-flex items-center gap-1 whitespace-nowrap">
      <I size={14} className={cx('shrink-0', color)} aria-hidden />
      {words(severity)}
    </span>
  )
}

export function Tag({ children, tone = 'plain', title }: { children: ReactNode; tone?: 'plain' | 'good' | 'warning' | 'critical' | 'accent'; title?: string }) {
  const dot = { plain: '', good: 'bg-good', warning: 'bg-warning', critical: 'bg-critical', accent: 'bg-accent' }[tone]
  return (
    <span title={title} className="inline-flex items-center gap-1.5 rounded bg-raised px-1.5 py-0.5 text-xs whitespace-nowrap">
      {dot && <span className={cx('size-1.5 rounded-full', dot)} aria-hidden />}
      {children}
    </span>
  )
}

export function Notice({ tone = 'info', children, action }: { tone?: 'info' | 'warning' | 'error' | 'good'; children: ReactNode; action?: ReactNode }) {
  const [I, color] = { info: [Info, 'text-accent'], warning: [CircleAlert, 'text-warning'], error: [OctagonAlert, 'text-critical'], good: [CheckCircle2, 'text-good'] }[tone] as [LucideIcon, string]
  return (
    <div role={tone === 'error' ? 'alert' : 'status'} className="flex items-start gap-2.5 rounded-md border border-line bg-raised px-3 py-2 text-[13px]">
      <I size={16} className={cx('mt-0.5 shrink-0', color)} aria-hidden />
      <div className="min-w-0 flex-1 break-words">{children}</div>
      {action}
    </div>
  )
}

/** Loading, failure or "nothing here", so no list is ever silently blank. */
export function State({ query, empty, children }: { query: { data: unknown; error?: string; reload: () => void }; empty?: ReactNode; children: ReactNode }) {
  const has = query.data !== undefined
  return (
    <>
      {query.error && (
        <Notice tone="error" action={<Button onClick={() => query.reload()}>Try again</Button>}>
          {query.error}
          {has && ' The last available data is shown.'}
        </Notice>
      )}
      {!has && !query.error && (
        <p role="status" className="flex items-center gap-2 py-6 text-[13px] text-muted">
          <Loader2 size={16} className="animate-spin" aria-hidden /> Loading
        </p>
      )}
      {has && (empty && Array.isArray(query.data) && query.data.length === 0 ? <Empty>{empty}</Empty> : children)}
    </>
  )
}

export const Empty = ({ children }: { children: ReactNode }) => <div className="py-6 text-center text-[13px] text-muted">{children}</div>

export function SearchBox({ value, onChange, label }: { value: string; onChange: (v: string) => void; label: string }) {
  return (
    <span className="relative inline-flex items-center">
      <Search size={15} className="absolute left-2.5 text-muted" aria-hidden />
      <input type="search" aria-label={label} placeholder={label} value={value} onChange={(e) => onChange(e.target.value)} className="w-60 rounded-md border border-line bg-surface py-1.5 pr-2 pl-8 text-[13px] placeholder:text-muted" />
    </span>
  )
}

export function Select<T extends string>({ label, value, options, onChange, hideLabel }: { label: string; value: T; options: readonly (readonly [T, string])[]; onChange: (v: T) => void; hideLabel?: boolean }) {
  return (
    <label className="inline-flex items-center gap-2 text-[13px]">
      <span className={hideLabel ? 'sr-only' : 'text-muted'}>{label}</span>
      <span className="relative inline-flex items-center">
        <select value={value} onChange={(e) => onChange(e.target.value as T)} className="appearance-none rounded-md border border-line bg-surface py-1.5 pr-8 pl-2.5 text-[13px]">
          {options.map(([v, l]) => (
            <option key={v} value={v}>
              {l}
            </option>
          ))}
        </select>
        <ChevronDown size={14} className="pointer-events-none absolute right-2.5 text-muted" aria-hidden />
      </span>
    </label>
  )
}

export function Checkbox({ checked, onChange, children, disabled }: { checked: boolean; onChange: (v: boolean) => void; children: ReactNode; disabled?: boolean }) {
  return (
    <label className={cx('inline-flex items-start gap-2 text-[13px]', disabled ? 'opacity-50' : 'cursor-pointer')}>
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} className="mt-0.5 size-4 shrink-0 accent-(--accent)" />
      <span>{children}</span>
    </label>
  )
}

export function Tabs<T extends string>({ value, tabs, onChange, label }: { value: T; tabs: readonly (readonly [T, string])[]; onChange: (v: T) => void; label: string }) {
  const move = (e: React.KeyboardEvent, i: number) => {
    const d = { ArrowRight: 1, ArrowLeft: -1 }[e.key]
    if (!d) return
    const next = (i + d + tabs.length) % tabs.length
    onChange(tabs[next][0])
    ;(e.currentTarget.parentElement?.children[next] as HTMLElement | undefined)?.focus()
  }
  return (
    <div role="tablist" aria-label={label} className="flex flex-wrap gap-1 border-b border-line">
      {tabs.map(([v, l], i) => (
        <button key={v} type="button" role="tab" aria-selected={v === value} tabIndex={v === value ? 0 : -1} onKeyDown={(e) => move(e, i)} onClick={() => onChange(v)} className={cx('-mb-px border-b-2 px-3 py-2 text-[13px]', v === value ? 'border-accent font-medium' : 'border-transparent text-muted hover:text-ink')}>
          {l}
        </button>
      ))}
    </div>
  )
}

export function Meter({ value, label, limit = 90 }: { value: number; label: string; limit?: number }) {
  const v = Math.min(100, Math.max(0, value))
  const color = v >= Math.max(limit, 95) ? 'bg-critical' : v >= limit ? 'bg-warning' : 'bg-accent'
  return (
    <div role="meter" aria-label={label} aria-valuenow={Math.round(v)} aria-valuemin={0} aria-valuemax={100} className="h-1.5 overflow-hidden rounded-full bg-raised">
      <div className={cx('h-full rounded-full', color)} style={{ width: `${v}%` }} />
    </div>
  )
}

export function Facts({ items }: { items: (readonly [string, ReactNode] | false | '' | null | undefined)[] }) {
  return (
    <dl className="grid grid-cols-[minmax(7rem,auto)_1fr] gap-x-4 gap-y-1.5 text-[13px]">
      {items.filter((i) => !!i).map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-muted">{k}</dt>
          <dd className="min-w-0 break-words select-text">{v ?? 'Not available'}</dd>
        </div>
      ))}
    </dl>
  )
}

/** A modal dialog, or a side panel for details. Escape, focus trapping and focus return come from the browser. */
export function Dialog({ title, onClose, children, footer, side }: { title: ReactNode; onClose: () => void; children: ReactNode; footer?: ReactNode; side?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null)
  const id = useId()
  useEffect(() => {
    const d = ref.current
    if (d && !d.open) d.showModal()
    return () => d?.close()
  }, [])
  return (
    <dialog
      ref={ref}
      aria-labelledby={id}
      onCancel={(e) => {
        e.preventDefault()
        onClose()
      }}
      onMouseDown={(e) => e.target === e.currentTarget && onClose()}
      className={cx('flex flex-col border-line bg-surface p-0 text-ink', side ? 'fixed inset-y-0 right-0 left-auto m-0 h-full max-h-none w-[min(720px,92vw)] max-w-none border-l' : 'm-auto max-h-[86vh] w-[min(640px,92vw)] rounded-lg border')}
    >
      <header className="flex items-start justify-between gap-3 border-b border-line px-5 py-3.5">
        <h2 id={id} className="min-w-0 text-base font-semibold break-words">
          {title}
        </h2>
        <button type="button" aria-label="Close" onClick={onClose} className="rounded p-1 text-muted hover:bg-raised hover:text-ink">
          <X size={18} aria-hidden />
        </button>
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
      {footer && <footer className="flex flex-wrap justify-end gap-2 border-t border-line px-5 py-3">{footer}</footer>}
    </dialog>
  )
}

export function Section({ title, children, note }: { title: string; children: ReactNode; note?: ReactNode }) {
  return (
    <section className="border-b border-line py-4 first:pt-0 last:border-0 last:pb-0">
      <h3 className="mb-2 text-[13px] font-semibold">{title}</h3>
      {note && <p className="-mt-1 mb-2 text-xs text-muted">{note}</p>}
      {children}
    </section>
  )
}
