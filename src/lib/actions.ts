import { createContext, useContext } from 'react'
import type { ActionRequest, ActionStatus, Risk } from './types'

/** Opens the preview of an action. Nothing changes before the user confirms it there. */
export interface ActionStarter {
  start: (request: ActionRequest, finding?: string) => void
  undo: (id: string) => void
}

export const ActionContext = createContext<ActionStarter | null>(null)

export function useActions(): ActionStarter {
  const c = useContext(ActionContext)
  if (!c) throw new Error('useActions needs ActionContext')
  return c
}

export const RISK: Record<Risk, [string, 'plain' | 'accent' | 'warning' | 'critical']> = {
  informational: ['Information only', 'plain'],
  low: ['Low risk', 'plain'],
  moderate: ['Moderate risk', 'warning'],
  high: ['High risk', 'critical'],
}

export const STATUS: Record<ActionStatus, [string, 'plain' | 'good' | 'accent' | 'warning' | 'critical']> = {
  pending: ['Waiting for confirmation', 'plain'],
  approved: ['Approved', 'accent'],
  running: ['Running', 'accent'],
  completed: ['Completed', 'good'],
  failed: ['Failed', 'critical'],
  cancelled: ['Cancelled', 'plain'],
  reversed: ['Reversed', 'plain'],
  requires_attention: ['Needs a look', 'warning'],
}

export const CATEGORY: Record<string, string> = { process: 'Processes', startup: 'Startup', software: 'Software', firewall: 'Firewall', storage: 'Storage', sentinel: 'Sentinel' }
