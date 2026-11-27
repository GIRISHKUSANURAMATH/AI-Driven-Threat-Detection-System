import { describe, expect, it } from 'vitest'
import { formatBytes, formatDuration, formatNumber, formatPercent, formatScore, humanize, parseUtc } from './format'

describe('formatting', () => {
  it('shows missing values as a dash', () => {
    expect(formatNumber(null)).toBe('—')
    expect(formatPercent(undefined)).toBe('—')
    expect(formatScore(null)).toBe('—')
    expect(humanize(null)).toBe('—')
  })
  it('formats measured values exactly', () => {
    expect(formatPercent(0.2783, 2)).toBe('27.83%')
    expect(formatScore(0.99951)).toBe('0.9995')
    expect(formatBytes(2048)).toBe('2.0 KiB')
    expect(formatDuration(1500)).toBe('1.5 s')
    expect(humanize('false_positive')).toBe('false positive')
  })
})

describe('parseUtc', () => {
  it('reads UTC times with or without a zone suffix, never a doubled one', () => {
    expect(parseUtc('2026-11-26T14:00:00Z')?.toISOString()).toBe('2026-11-26T14:00:00.000Z')
    expect(parseUtc('2026-11-26T14:00:00')?.toISOString()).toBe('2026-11-26T14:00:00.000Z')
    expect(parseUtc('2026-11-26T19:30:00+05:30')?.toISOString()).toBe('2026-11-26T14:00:00.000Z')
    expect(parseUtc('not a time')).toBeNull()
    expect(parseUtc(null)).toBeNull()
  })
})
