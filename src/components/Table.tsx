import { ArrowDown, ArrowUp } from 'lucide-react'
import { useMemo, useState, type ReactNode } from 'react'
import { count } from '../lib/format'
import { Button, Empty } from './ui'

export interface Column<T> {
  key: string
  label: string
  /** The value used for sorting. Columns without it cannot be sorted. */
  value?: (row: T) => string | number | null | undefined
  render?: (row: T) => ReactNode
  /** For paths and commands, which need more room than names. */
  long?: boolean
  align?: 'right'
  /** Hidden in narrow windows. */
  wide?: boolean
}

export type Compare<T> = (a: T, b: T) => number

export function comparator<T>(value: NonNullable<Column<T>['value']>, desc: boolean): Compare<T> {
  return (a, b) => {
    const [x, y] = [value(a), value(b)]
    // Missing values go last in both directions.
    if (x == null || y == null) return x == null ? (y == null ? 0 : 1) : -1
    const d = typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true, sensitivity: 'base' })
    return desc ? -d : d
  }
}

interface Props<T> {
  label: string
  columns: Column<T>[]
  rows: T[]
  rowKey: (row: T) => string
  sort?: { key: string; desc: boolean }
  onOpen?: (row: T) => void
  openLabel?: (row: T) => string
  empty: ReactNode
  /** Replaces plain sorting, e.g. to keep a tree together. */
  arrange?: (rows: T[], compare: Compare<T>) => T[]
  page?: number
}

export function Table<T>({ label, columns, rows, rowKey, sort: initial, onOpen, openLabel, empty, arrange, page = 200 }: Props<T>) {
  const [sort, setSort] = useState(initial)
  const [limit, setLimit] = useState(page)
  const sorted = useMemo(() => {
    const value = columns.find((c) => c.key === sort?.key)?.value
    const compare: Compare<T> = value && sort ? comparator(value, sort.desc) : () => 0
    return arrange ? arrange(rows, compare) : [...rows].sort(compare)
  }, [rows, columns, sort, arrange])
  if (!rows.length) return <Empty>{empty}</Empty>

  const click = (c: Column<T>) => setSort((s) => (s?.key === c.key ? { key: c.key, desc: !s.desc } : { key: c.key, desc: c.align === 'right' }))
  const hide = (c: Column<T>) => (c.wide ? 'max-lg:hidden' : '')
  return (
    <div className="overflow-x-auto">
      <table aria-label={label} className="w-full border-collapse text-[13px]">
        <thead>
          <tr className="border-b border-line">
            {columns.map((c) => {
              const active = sort?.key === c.key
              const I = sort?.desc ? ArrowDown : ArrowUp
              return (
                <th key={c.key} scope="col" aria-sort={active ? (sort.desc ? 'descending' : 'ascending') : undefined} className={`px-2.5 py-2 text-xs font-medium text-muted ${c.align === 'right' ? 'text-right' : 'text-left'} ${hide(c)}`}>
                  {c.value ? (
                    <button type="button" onClick={() => click(c)} className={`inline-flex items-center gap-1 whitespace-nowrap hover:text-ink ${active ? 'text-ink' : ''}`}>
                      {c.label}
                      {active && <I size={12} aria-hidden />}
                    </button>
                  ) : (
                    c.label
                  )}
                </th>
              )
            })}
          </tr>
        </thead>
        <tbody>
          {sorted.slice(0, limit).map((r) => (
            <tr
              key={rowKey(r)}
              onClick={onOpen && (() => onOpen(r))}
              onKeyDown={onOpen && ((e) => e.key === 'Enter' && e.target === e.currentTarget && onOpen(r))}
              tabIndex={onOpen ? 0 : undefined}
              aria-label={onOpen && openLabel ? openLabel(r) : undefined}
              className={`border-b border-line/60 last:border-0 ${onOpen ? 'cursor-pointer hover:bg-raised focus-visible:-outline-offset-2' : ''}`}
            >
              {columns.map((c) => (
                <td key={c.key} title={typeof c.value?.(r) === 'string' ? String(c.value(r)) : undefined} className={`${c.long ? 'max-w-[26rem]' : 'max-w-56'} truncate px-2.5 py-1.5 ${c.align === 'right' ? 'text-right tabular-nums' : ''} ${hide(c)}`}>
                  {c.render ? c.render(r) : (c.value?.(r) ?? 'Unknown')}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      {rows.length > limit && (
        <div className="flex items-center justify-center gap-3 py-3 text-xs text-muted">
          Showing {count(limit)} of {count(rows.length)}
          <Button onClick={() => setLimit((l) => l + page)}>Show more</Button>
        </div>
      )}
    </div>
  )
}
