const UNITS = ['B', 'KB', 'MB', 'GB', 'TB']

export function bytes(n: number | null | undefined): string {
  if (n == null || !Number.isFinite(n)) return 'Unknown'
  let v = Math.abs(n)
  let i = 0
  while (v >= 1024 && i < UNITS.length - 1) {
    v /= 1024
    i++
  }
  const digits = i === 0 || v >= 100 ? 0 : 1
  return `${n < 0 ? '-' : ''}${v.toFixed(digits)} ${UNITS[i]}`
}

export const rate = (n: number) => `${bytes(n)}/s`
export const percent = (n: number | null | undefined, digits = 0) => (n == null ? 'Not available' : `${n.toFixed(digits)}%`)
export const count = (n: number) => n.toLocaleString('en-US')
export const plural = (n: number, one: string, many = `${one}s`) => `${count(n)} ${n === 1 ? one : many}`
export const share = (part: number, whole: number) => (whole > 0 ? (part / whole) * 100 : 0)

export function duration(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds))
  const [d, h, m] = [Math.floor(s / 86400), Math.floor((s % 86400) / 3600), Math.floor((s % 3600) / 60)]
  if (d) return `${d} d ${h} h`
  if (h) return `${h} h ${m} min`
  if (m) return `${m} min`
  return `${s} s`
}

export function ago(ts: number | null | undefined, now = Date.now()): string {
  if (!ts) return 'Never'
  const s = (now - ts) / 1000
  if (s < 60) return 'Just now'
  if (s < 3600) return `${Math.floor(s / 60)} min ago`
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`
  if (s < 86400 * 30) return plural(Math.floor(s / 86400), 'day') + ' ago'
  return date(ts)
}

export const date = (ts: number) => new Date(ts).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })
export const dateTime = (ts: number) => new Date(ts).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
export const time = (ts: number, seconds = false) => new Date(ts).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: seconds ? '2-digit' : undefined })

/** How long ago a moment in Unix seconds was, as a duration. */
export const since = (seconds: number) => duration(Date.now() / 1000 - seconds)

/** `process_started` becomes `Process started`. */
export function words(s: string): string {
  const t = s.replaceAll('_', ' ')
  return t.charAt(0).toUpperCase() + t.slice(1)
}
