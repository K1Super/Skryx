import { describe, expect, it } from 'vitest'

import { displayStatus, mapTaskRow, taskDurationMs, type TaskApiItem } from './taskUtils'

function makeTask(overrides: Partial<TaskApiItem> = {}): TaskApiItem {
  return {
    id: '0f8fad5b-d9cb-469f-a165-70867728950e',
    name: '',
    target: 'http://target.test',
    status: 'pending',
    ...overrides,
  }
}

describe('displayStatus', () => {
  it('活动状态统一为 running', () => {
    expect(displayStatus('pending')).toBe('running')
    expect(displayStatus('running')).toBe('running')
  })

  it('error 映射为 failed，空值回退 stopped', () => {
    expect(displayStatus('error')).toBe('failed')
    expect(displayStatus('')).toBe('stopped')
    expect(displayStatus('completed')).toBe('completed')
  })
})

describe('taskDurationMs', () => {
  it('使用开始与完成时间计算耗时', () => {
    const task = makeTask({
      started_at: '2026-01-01T00:00:00Z',
      completed_at: '2026-01-01T00:00:10Z',
    })
    expect(taskDurationMs(task)).toBe(10_000)
  })

  it('未开始或占位时间返回 0', () => {
    expect(taskDurationMs(makeTask())).toBe(0)
    expect(taskDurationMs(makeTask({
      started_at: '0001-01-01T00:00:00Z',
      completed_at: '0001-01-01T00:00:00Z',
    }))).toBe(0)
  })
})

describe('mapTaskRow', () => {
  it('按扫描进度计算百分比', () => {
    const row = mapTaskRow(makeTask({
      statistics: { total_urls: 200, scanned_urls: 50, vuln_count: 3 },
    }))
    expect(row.progress).toBe(25)
    expect(row.vulnCount).toBe(3)
    expect(row.status).toBe('running')
  })

  it('完成且无统计时进度为 100', () => {
    expect(mapTaskRow(makeTask({ status: 'completed' })).progress).toBe(100)
  })

  it('任务编号基于创建日期与序号', () => {
    const row = mapTaskRow(makeTask({
      task_no: 1,
      created_at: '2026-01-01T00:00:00Z',
    }))
    expect(row.taskNo).toBe('T20260101001')
  })

  it('缺少序号时回退 UUID 前缀，缺少名称时使用默认名', () => {
    const row = mapTaskRow(makeTask())
    expect(row.taskNo).toBe('0f8fad5b')
    expect(row.name).toBe('扫描任务')
  })
})
