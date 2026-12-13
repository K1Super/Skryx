import React from 'react'
import { Select, Spin } from 'antd'
import { useQuery } from '@tanstack/react-query'
import request from '../utils/request'
import { formatDateTime } from '../components/common'
import type { TaskListResponse } from '../pages/scan/taskUtils'

interface TaskSelectorProps {
  value?: string
  onChange: (taskId?: string) => void
  style?: React.CSSProperties
  placeholder?: string
}

const STATUS_TEXT: Record<string, string> = {
  pending: '排队中',
  running: '扫描中',
  completed: '已完成',
  stopped: '已终止',
  failed: '扫描失败',
}

/** 任务选择器：留空表示“最近有结果的任务”。 */
const TaskSelector: React.FC<TaskSelectorProps> = ({ value, onChange, style, placeholder }) => {
  const tasksQuery = useQuery({
    queryKey: ['scan-tasks', 'options'],
    queryFn: () => request.get('/scan/tasks', {
      params: { page: 1, page_size: 100 },
    }) as Promise<TaskListResponse>,
    staleTime: 30_000,
  })

  const options = (tasksQuery.data?.data || []).map((task) => ({
    value: task.id,
    label: `${task.name || '扫描任务'} · ${STATUS_TEXT[task.status] || task.status} · ${formatDateTime(task.created_at)}`,
  }))

  return (
    <Select
      allowClear
      showSearch
      optionFilterProp="label"
      placeholder={placeholder || '自动：最近有结果的任务'}
      value={value}
      onChange={(next) => onChange(next || undefined)}
      options={options}
      loading={tasksQuery.isFetching}
      notFoundContent={tasksQuery.isFetching ? <Spin size="small" /> : '暂无任务'}
      style={{ width: 360, ...style }}
    />
  )
}

export default TaskSelector
