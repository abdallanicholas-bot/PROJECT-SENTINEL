import { ShieldAlert, Undo2 } from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { ActionContext, RISK, STATUS, useActions } from '../lib/actions'
import { api, errorText } from '../lib/api'
import { dateTime } from '../lib/format'
import type { ActionPreview, ActionRecord, ActionRequest } from '../lib/types'
import { ActionButton } from './shared'
import { Button, Checkbox, Dialog, Facts, Notice, Tag } from './ui'

type Job = { request: ActionRequest; finding?: string } | { undo: string }

/** Gives every page the same way to start an action: preview, confirmation, result. */
export function ActionProvider({ children }: { children: ReactNode }) {
  const [job, setJob] = useState<{ id: number; job: Job }>()
  const next = useRef(0)
  const open = useCallback((j: Job) => setJob({ id: ++next.current, job: j }), [])
  const starter = useMemo(() => ({ start: (request: ActionRequest, finding?: string) => open({ request, finding }), undo: (undo: string) => open({ undo }) }), [open])
  return (
    <ActionContext value={starter}>
      {children}
      {job && <ActionDialog key={job.id} job={job.job} onClose={() => setJob(undefined)} />}
    </ActionContext>
  )
}

export function Outcome({ a }: { a: ActionRecord }) {
  const tone = a.status === 'completed' ? 'good' : a.status === 'failed' ? 'error' : 'warning'
  return (
    <Notice tone={tone}>
      <strong className="font-medium">{STATUS[a.status][0]}.</strong> {a.error ?? a.verification ?? a.result}
      {a.error && a.verification && ` ${a.verification}`}
    </Notice>
  )
}

function ActionDialog({ job, onClose }: { job: Job; onClose: () => void }) {
  const [preview, setPreview] = useState<ActionPreview>()
  const [record, setRecord] = useState<ActionRecord>()
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)
  const [understood, setUnderstood] = useState(false)
  const [typed, setTyped] = useState('')
  const token = useRef<string>(undefined)

  useEffect(() => {
    let gone = false
    const ask = 'undo' in job ? api.actionPrepareUndo(job.undo) : api.actionPrepare(job.request, job.finding)
    ask.then(
      (p) => {
        // Closed before the answer came: nobody can confirm this preview any more.
        if (gone) return void (p.refused || api.actionCancel(p.token).catch(() => {}))
        if (!p.refused) token.current = p.token
        setPreview(p)
      },
      (e) => gone || setError(errorText(e)),
    )
    return () => {
      gone = true
    }
  }, [job])

  const close = () => {
    if (token.current && !busy) void api.actionCancel(token.current).catch(() => {})
    onClose()
  }
  const confirm = async () => {
    if (!preview) return
    setBusy(true)
    setError(undefined)
    try {
      setRecord(await api.actionConfirm({ token: preview.token, understood, typed }))
      token.current = undefined
    } catch (e) {
      setError(errorText(e))
    } finally {
      setBusy(false)
    }
  }
  const p = preview
  const ready = !!p && !p.refused && (p.confirm === 'click' || understood) && (p.confirm !== 'type' || typed.trim().toLowerCase() === p.phrase?.toLowerCase())
  const done = record !== undefined
  return (
    <Dialog
      title={p?.title ?? 'Preparing'}
      onClose={close}
      footer={
        <>
          <Button onClick={close}>{done || p?.refused || !p ? 'Close' : busy ? 'Continue in the background' : 'Cancel'}</Button>
          {p && !p.refused && !done && (
            <Button kind={p.definition.risk === 'high' ? 'danger' : 'primary'} busy={busy} disabled={!ready} onClick={confirm}>
              {p.title}
            </Button>
          )}
        </>
      }
    >
      <div className="space-y-4 text-[13px]">
        {error && <Notice tone="error">{error}</Notice>}
        {!p && !error && <p className="text-muted">Checking the current state of this computer.</p>}
        {p && (
          <>
            <p>{p.outcome}</p>
            {p.refused && <Notice tone="warning">{p.refused}</Notice>}
            <Facts items={p.facts} />
            {!p.refused && !done && (
              <>
                {p.warnings.length > 0 && (
                  <ul aria-label="Before you continue" className="list-disc space-y-1 pl-4">
                    {p.warnings.map((w) => (
                      <li key={w}>{w}</li>
                    ))}
                  </ul>
                )}
                <Facts
                  items={[
                    [
                      'Risk',
                      <Tag key="r" tone={RISK[p.definition.risk][1]}>
                        {RISK[p.definition.risk][0]}
                      </Tag>,
                    ],
                    ['Afterwards', p.definition.verification],
                    [p.reversible ? 'Can be undone' : 'Cannot be undone here', p.undoNote],
                  ]}
                />
                {p.administrator && (
                  <p className="flex gap-2 text-muted">
                    <ShieldAlert size={16} aria-hidden className="mt-0.5 shrink-0 text-warning" />
                    Windows will ask for administrator rights for this one change. This build has no digital signature, so Windows shows the publisher as unknown.
                  </p>
                )}
                {p.confirm !== 'click' && (
                  <div className="space-y-3 border-t border-line pt-3">
                    <Checkbox checked={understood} onChange={setUnderstood} disabled={busy}>
                      I understand what will happen
                    </Checkbox>
                    {p.confirm === 'type' && (
                      <label className="block">
                        Type <strong className="font-medium select-text">{p.phrase}</strong> to confirm
                        <input
                          type="text"
                          autoComplete="off"
                          spellCheck={false}
                          disabled={busy}
                          value={typed}
                          onChange={(e) => setTyped(e.target.value)}
                          className="mt-1 block w-full rounded-md border border-line bg-surface px-2.5 py-1.5"
                        />
                      </label>
                    )}
                  </div>
                )}
                {busy && (
                  <p role="status" className="text-muted">
                    Working. The result is also written to the action history.
                  </p>
                )}
              </>
            )}
            {record && <Outcome a={record} />}
          </>
        )}
      </div>
    </Dialog>
  )
}

/** One entry of the action history with everything that was recorded. */
export function RecordDialog({ a, onClose }: { a: ActionRecord; onClose: () => void }) {
  const { undo } = useActions()
  const canUndo = !!a.undo && !a.reversedBy && (a.status === 'completed' || a.status === 'requires_attention')
  const at = (t: number | null) => t && dateTime(t)
  return (
    <Dialog
      title={a.name}
      onClose={onClose}
      footer={
        <>
          {a.status === 'requires_attention' && <ActionButton run={() => api.actionRecheck(a.id)}>Check again</ActionButton>}
          {canUndo && (
            <Button
              icon={Undo2}
              onClick={() => {
                onClose()
                undo(a.id)
              }}
            >
              Undo
            </Button>
          )}
          <Button onClick={onClose}>Close</Button>
        </>
      }
    >
      <div className="space-y-4">
        <Outcome a={a} />
        <Facts
          items={[
            ['Applies to', a.target],
            ['Risk', RISK[a.risk][0]],
            ['Prepared', at(a.created)],
            a.approved != null && ['Approved', `${at(a.approved)}. ${a.confirmation ?? ''}`],
            a.started != null && ['Started', at(a.started)],
            a.finished != null && ['Finished', at(a.finished)],
            a.result && ['Reported', a.result],
            a.verification && ['Checked', a.verification],
            ['Administrator rights', a.administrator ? 'Asked for this change' : 'Not needed'],
            a.reverses && ['Kind', 'This action put back an earlier change.'],
            a.reversedBy && ['Reversed', 'A later action put back the earlier state.'],
            ['Undo', canUndo ? 'Possible while nothing else changes it' : a.undoNote],
          ]}
        />
      </div>
    </Dialog>
  )
}
