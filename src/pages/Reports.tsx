import { useState } from 'react'
import { Reveal } from '../components/shared'
import { Button, Card, Notice, Page, Select } from '../components/ui'
import { api } from '../lib/api'
import { useAction } from '../lib/hooks'
import { WINDOWS } from '../lib/platform'
import { useApp } from '../lib/settings'

type Format = 'html' | 'pdf' | 'json'
const ABOUT: Record<Format, string> = { html: 'One file that opens in any browser.', pdf: 'Made with Microsoft Edge, which is part of Windows.', json: 'All values, for other programs.' }

export function Reports() {
  const { info } = useApp()
  const [hours, setHours] = useState('24')
  const [format, setFormat] = useState<Format>('html')
  const [files, setFiles] = useState<string[]>([])
  const { busy, error, run } = useAction()
  const create = async () => {
    const f = await run('report', () => api.exportReport(Number(hours), format))
    if (f) setFiles((l) => [f, ...l])
  }
  return (
    <Page title="Reports" intro="Save a diagnostic report to keep it, compare it later or show it to someone who helps you.">
      <Card title="New report" note="Contains computer details, performance averages, the largest processes, open findings, investigations and recent events.">
        <div className="flex flex-wrap items-center gap-3">
          <Select
            label="Period"
            value={hours}
            onChange={setHours}
            options={[
              ['1', 'Last hour'],
              ['24', 'Last 24 hours'],
              ['168', 'Last 7 days'],
              ['720', 'Last 30 days'],
            ]}
          />
          <Select
            label="Format"
            value={format}
            onChange={setFormat}
            options={[
              ['html', 'HTML'],
              ...(WINDOWS ? [['pdf', 'PDF'] as const] : []),
              ['json', 'JSON'],
            ]}
          />
          <Button kind="primary" busy={!!busy} onClick={create}>
            Create report
          </Button>
          <span className="text-xs text-muted">{ABOUT[format]}</span>
        </div>
        {error && (
          <div className="mt-3">
            <Notice tone="error">{error}</Notice>
          </div>
        )}
        <p className="mt-4 text-xs break-all text-muted">Reports are saved in {info.reportsDir}. They name your computer, programs and some file paths, so look through a report before you share it.</p>
      </Card>
      {files.length > 0 && (
        <Card title="Created now">
          <ul className="space-y-2">
            {files.map((f) => (
              <li key={f} className="flex flex-wrap items-center justify-between gap-3 text-[13px]">
                <span className="min-w-0 break-all">{f.split('\\').pop()}</span>
                <Reveal path={f} />
              </li>
            ))}
          </ul>
        </Card>
      )}
    </Page>
  )
}
