import { describe, expect, it } from 'vitest'
import { ago, bytes, duration, percent, plural, share, words } from './format'

describe('format', () => {
  it('chooses readable units', () => {
    expect([0, 900, 1536, 150 * 1024 ** 2, 2.5 * 1024 ** 4].map(bytes)).toEqual(['0 B', '900 B', '1.5 KB', '150 MB', '2.5 TB'])
    expect(bytes(null)).toBe('Unknown')
    expect(bytes(NaN)).toBe('Unknown')
    expect(bytes(-2048)).toBe('-2.0 KB')
  })
  it('never shows a missing value as zero', () => {
    expect(percent(null)).toBe('Not available')
    expect(percent(0)).toBe('0%')
    expect(ago(null)).toBe('Never')
  })
  it('describes time', () => {
    const now = 1_700_000_000_000
    expect([5, 120, 7200, 86400, 3 * 86400].map((s) => ago(now - s * 1000, now))).toEqual(['Just now', '2 min ago', '2 h ago', '1 day ago', '3 days ago'])
    expect([5, 90, 3700, 90000].map(duration)).toEqual(['5 s', '1 min', '1 h 1 min', '1 d 1 h'])
  })
  it('handles counts and words', () => {
    expect([plural(1, 'file'), plural(1200, 'file'), plural(2, 'copy', 'copies')]).toEqual(['1 file', '1,200 files', '2 copies'])
    expect(share(1, 0)).toBe(0)
    expect(words('process_started')).toBe('Process started')
  })
})
