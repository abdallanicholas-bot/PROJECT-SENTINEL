import { useMemo, useState } from 'react'
import { CartesianGrid, Line, LineChart, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { date, time } from '../lib/format'
import { Button, Card, Empty } from './ui'

export interface Series<T> {
  label: string
  value: (row: T) => number | null | undefined
}

const COLORS = ['var(--series-1)', 'var(--series-2)', 'var(--series-3)']

interface Props<T> {
  title: string
  note?: string
  rows: T[]
  series: Series<T>[]
  format: (n: number) => string
  /** Fixed upper end, e.g. 100 for percentages. */
  max?: number
  limit?: { value: number; label: string }
  empty?: string
  height?: number
}

/** A line chart over time, with a tooltip and the same numbers as a table. */
export function TimeChart<T extends { ts: number }>({ title, note, rows, series, format, max, limit, empty = 'No measurements in this period yet.', height = 170 }: Props<T>) {
  const [table, setTable] = useState(false)
  const data = useMemo(() => rows.map((r) => ({ ts: r.ts, ...Object.fromEntries(series.map((s, i) => [`s${i}`, s.value(r) ?? null])) }) as Record<string, number | null>), [rows, series])
  const filled = data.filter((d) => series.some((_, i) => d[`s${i}`] != null))
  const long = rows.length > 1 && rows[rows.length - 1].ts - rows[0].ts >= 86_000_000
  const live = rows.length > 1 && rows[rows.length - 1].ts - rows[0].ts < 900_000
  const when = (ts: number) => (long ? `${date(ts)}, ${time(ts)}` : time(ts, live))
  const last = filled[filled.length - 1]
  return (
    <Card
      title={title}
      note={note}
      actions={
        filled.length > 0 && (
          <Button kind="quiet" onClick={() => setTable(!table)}>
            {table ? 'Chart' : 'Table'}
          </Button>
        )
      }
    >
      {!filled.length ? (
        <Empty>{empty}</Empty>
      ) : (
        <>
          <ul className="mb-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
            {series.map((s, i) => (
              <li key={s.label} className="inline-flex items-center gap-1.5">
                {series.length > 1 && <span aria-hidden className="h-0.5 w-3.5 rounded" style={{ background: COLORS[i] }} />}
                {s.label} <span className="font-medium text-ink tabular-nums">{last[`s${i}`] == null ? 'Not available' : format(last[`s${i}`]!)}</span>
              </li>
            ))}
          </ul>
          {table ? (
            <div className="overflow-y-auto" style={{ height }}>
              <table aria-label={title} className="w-full text-xs tabular-nums">
                <thead>
                  <tr className="text-left text-muted">
                    <th className="py-1 font-medium">Time</th>
                    {series.map((s) => (
                      <th key={s.label} className="py-1 text-right font-medium">
                        {s.label}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {filled.toReversed().map((d) => (
                    <tr key={d.ts} className="border-t border-line/60">
                      <td className="py-1">{when(d.ts!)}</td>
                      {series.map((s, i) => (
                        <td key={s.label} className="py-1 text-right">
                          {d[`s${i}`] == null ? 'Not available' : format(d[`s${i}`]!)}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div style={{ height }} role="img" aria-label={`${title} over time. Use Table for the values.`}>
              <ResponsiveContainer width="100%" height="100%" minWidth={0}>
                <LineChart data={data} margin={{ top: 6, right: 8, bottom: 0, left: 0 }}>
                  <CartesianGrid vertical={false} stroke="var(--line)" />
                  <XAxis dataKey="ts" type="number" scale="time" domain={['dataMin', 'dataMax']} tickFormatter={(t: number) => (long ? date(t) : time(t, live))} tick={{ fill: 'var(--muted)', fontSize: 11 }} stroke="var(--line)" tickLine={false} minTickGap={80} />
                  <YAxis domain={[0, max ?? 'auto']} tickFormatter={(n: number) => format(n)} width={66} tickCount={5} tick={{ fill: 'var(--muted)', fontSize: 11 }} axisLine={false} tickLine={false} />
                  <Tooltip
                    isAnimationActive={false}
                    cursor={{ stroke: 'var(--muted)', strokeWidth: 1 }}
                    contentStyle={{ background: 'var(--raised)', border: '1px solid var(--line)', borderRadius: 6, fontSize: 12 }}
                    itemStyle={{ color: 'var(--ink)' }}
                    labelStyle={{ color: 'var(--muted)' }}
                    labelFormatter={(t) => when(Number(t))}
                    formatter={(v, name) => [v == null ? 'Not available' : format(Number(v)), String(name)]}
                  />
                  {limit && <ReferenceLine y={limit.value} stroke="var(--muted)" strokeWidth={1.5} strokeDasharray="6 4" label={{ value: `${limit.label} ${format(limit.value)}`, position: 'insideTopRight', fill: 'var(--muted)', fontSize: 11 }} />}
                  {series.map((s, i) => (
                    <Line key={s.label} name={s.label} dataKey={`s${i}`} stroke={COLORS[i]} strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" dot={false} activeDot={{ r: 4, stroke: 'var(--surface)', strokeWidth: 2 }} isAnimationActive={false} />
                  ))}
                </LineChart>
              </ResponsiveContainer>
            </div>
          )}
        </>
      )}
    </Card>
  )
}
