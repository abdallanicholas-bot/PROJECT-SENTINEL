import { listen } from '@tauri-apps/api/event'
import { useCallback, useEffect, useRef, useState } from 'react'
import { errorText } from './api'

/** Answers are kept between pages, so going back shows the last data at once. */
const cache = new Map<string, unknown>()
export const clearCache = () => cache.clear()

export interface Query<T> {
  data: T | undefined
  error: string | undefined
  reload: () => Promise<void>
}

interface Options {
  /** Backend events that mean the answer has changed. */
  on?: string[]
  /** Also ask again at this interval. */
  every?: number
  enabled?: boolean
}

/** Runs `load` now, after the listed backend events and on an interval. Old data stays visible on errors. */
export function useQuery<T>(key: string, load: () => Promise<T>, { on = [], every, enabled = true }: Options = {}): Query<T> {
  const [state, setState] = useState<{ key: string; data?: T; error?: string }>({ key, data: cache.get(key) as T | undefined })
  const latest = useRef(load)
  const run = useRef({ busy: false, again: false, key })
  useEffect(() => {
    latest.current = load
  })

  const reload = useCallback(async () => {
    const r = run.current
    if (r.busy && r.key === key) {
      r.again = true
      return
    }
    const mine: { busy: boolean; again: boolean; key: string } = { busy: true, again: false, key }
    run.current = mine
    do {
      mine.again = false
      try {
        const data = await latest.current()
        cache.set(key, data)
        if (run.current === mine) setState({ key, data })
      } catch (e) {
        if (run.current === mine) setState((s) => ({ key, data: s.key === key ? s.data : undefined, error: errorText(e) }))
      }
    } while (mine.again && run.current === mine)
    mine.busy = false
  }, [key])

  const events = on.join()
  useEffect(() => {
    if (!enabled) return
    const start = setTimeout(() => void reload(), 0)
    const stops = events ? events.split(',').map((e) => listen(e, () => void reload())) : []
    const timer = every ? setInterval(() => void reload(), every) : undefined
    return () => {
      clearTimeout(start)
      clearInterval(timer)
      stops.forEach((s) => void s.then((off) => off()))
    }
  }, [reload, events, every, enabled])

  const current = state.key === key ? state : { data: cache.get(key) as T | undefined, error: undefined }
  return { data: current.data, error: current.error, reload }
}

/** Wraps a user action: tracks progress and shows the backend's message when it fails. */
export function useAction() {
  const [busy, setBusy] = useState<string>()
  const [error, setError] = useState<string>()
  const run = useCallback(async <T,>(name: string, f: () => Promise<T>): Promise<T | undefined> => {
    setBusy(name)
    setError(undefined)
    try {
      return await f()
    } catch (e) {
      setError(errorText(e))
      return undefined
    } finally {
      setBusy(undefined)
    }
  }, [])
  return { busy, error, run, clear: () => setError(undefined) }
}

/** The page and its parameters live in the address, e.g. `#/processes?pid=4`. */
export function useRoute() {
  const read = () => {
    const [path, query] = window.location.hash.replace(/^#\/?/, '').split('?')
    return { page: path || 'overview', params: new URLSearchParams(query ?? '') }
  }
  const [route, setRoute] = useState(read)
  useEffect(() => {
    const f = () => setRoute(read())
    window.addEventListener('hashchange', f)
    return () => window.removeEventListener('hashchange', f)
  }, [])
  return route
}

export function go(page: string, params: Record<string, string> = {}) {
  const q = new URLSearchParams(params).toString()
  window.location.hash = `/${page}${q ? `?${q}` : ''}`
}
