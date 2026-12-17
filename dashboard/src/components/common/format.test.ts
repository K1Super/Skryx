import { describe, expect, it } from 'vitest'

import { formatDateTime, formatDuration, parseGoDuration } from './format'

describe('parseGoDuration', () => {
  it('解析复合 Go duration', () => {
    expect(parseGoDuration('1h7m3.5s')).toBeCloseTo(4_023_500, 3)
  })

  it('解析毫秒与微秒单位', () => {
    expect(parseGoDuration('250ms')).toBe(250)
    expect(parseGoDuration('1500us')).toBeCloseTo(1.5, 5)
    expect(parseGoDuration('2µs')).toBeCloseTo(0.002, 5)
  })

  it('空值与非法值返回 0', () => {
    expect(parseGoDuration('')).toBe(0)
    expect(parseGoDuration('abc')).toBe(0)
  })
})

describe('formatDuration', () => {
  it('按小时/分钟/秒分段展示', () => {
    expect(formatDuration(4_023_000)).toBe('1 小时 7 分 3 秒')
    expect(formatDuration(125_000)).toBe('2 分 5 秒')
    expect(formatDuration(9_000)).toBe('9 秒')
  })

  it('异常值使用占位符', () => {
    expect(formatDuration(0)).toBe('--')
    expect(formatDuration(-1)).toBe('--')
    expect(formatDuration(Number.NaN)).toBe('--')
  })
})

describe('formatDateTime', () => {
  it('输出 YYYY-MM-DD HH:mm:ss', () => {
    expect(formatDateTime(new Date(2026, 0, 2, 3, 4, 5))).toBe('2026-01-02 03:04:05')
  })

  it('空值与非法输入返回占位符', () => {
    expect(formatDateTime('')).toBe('--')
    expect(formatDateTime(null)).toBe('--')
    expect(formatDateTime('not-a-date')).toBe('--')
  })
})
