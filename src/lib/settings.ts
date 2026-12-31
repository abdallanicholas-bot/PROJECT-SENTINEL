import { createContext, useContext } from 'react'
import type { AppInfo, Settings } from './types'

export interface AppState {
  settings: Settings
  info: AppInfo
  save: (change: Partial<Settings>) => Promise<void>
}

export const AppContext = createContext<AppState | null>(null)

export function useApp(): AppState {
  const c = useContext(AppContext)
  if (!c) throw new Error('useApp needs AppContext')
  return c
}
