export interface TaskStatistics {
  total_urls?: number
  scanned_urls?: number
  vuln_count?: number
}

export interface TaskApiItem {
  id: string
  task_no?: number
  name: string
  target: string
  status: string
  created_at?: string
  started_at?: string
  completed_at?: string
  max_severity?: string
  template_set?: string
  template_keys?: string[]
  tags?: string[]
  severities?: string[]
  scope?: string[]
  exclude_paths?: string[]
  concurrency?: number
  max_depth?: number
  timeout?: number
  statistics?: TaskStatistics
}

export interface TaskListResponse {
  data: TaskApiItem[]
  total: number
  page: number
  pageSize: number
}

export interface TaskRow {
  id: string
  rawStatus: string
  taskNo: string
  name: string
  target: string
  status: string
  progress: number
  vulnCount: number
  maxSeverity: string
  scannedURLs: number
  totalURLs: number
  durationMs: number
  startedAt: string
  createdAt: string
  completedAt: string
  templateSet: string
  templateKeys: string[]
  tags: string[]
  severities: string[]
  scope: string[]
  excludePaths: string[]
  concurrency: number
  maxDepth: number
  timeout: number
}

const activeStatuses = ['pending', 'running']

export function displayStatus(status: string): string {
  if (activeStatuses.includes(status)) return 'running'
  if (status === 'error') return 'failed'
  return status || 'stopped'
}

function normalizeTime(value?: string): string {
  if (!value || value.startsWith('0001-01-01')) return ''
  return value
}

/** 任务编号来自后端持久化序号，缺失时回退真实 UUID 前缀。 */
function displayTaskNo(task: TaskApiItem): string {
  if (!task.task_no) {
    return task.id ? task.id.slice(0, 8) : '-'
  }
  const createdAt = normalizeTime(task.created_at)
  const date = createdAt ? new Date(createdAt) : new Date()
  if (Number.isNaN(date.getTime())) {
    return `#${task.task_no}`
  }
  const datePart = `${date.getFullYear()}${String(date.getMonth() + 1).padStart(2, '0')}${String(date.getDate()).padStart(2, '0')}`
  return `T${datePart}${String(task.task_no).padStart(3, '0')}`
}

export function taskDurationMs(task: TaskApiItem): number {
  const startedAt = normalizeTime(task.started_at)
  if (!startedAt) return 0
  const start = new Date(startedAt).getTime()
  if (Number.isNaN(start)) return 0
  const completedAt = normalizeTime(task.completed_at)
  const end = completedAt ? new Date(completedAt).getTime() : Date.now()
  if (Number.isNaN(end)) return 0
  return Math.max(0, end - start)
}

export function mapTaskRow(task: TaskApiItem): TaskRow {
  const totalURLs = task.statistics?.total_urls || 0
  const scannedURLs = task.statistics?.scanned_urls || 0
  const progress = totalURLs > 0
    ? Math.round((scannedURLs / totalURLs) * 100)
    : (task.status === 'completed' ? 100 : 0)
  const startedAt = normalizeTime(task.started_at)

  return {
    id: task.id,
    rawStatus: task.status,
    taskNo: displayTaskNo(task),
    name: task.name || '扫描任务',
    target: task.target || '',
    status: displayStatus(task.status),
    progress,
    vulnCount: task.statistics?.vuln_count || 0,
    maxSeverity: task.max_severity || '',
    scannedURLs,
    totalURLs,
    durationMs: taskDurationMs(task),
    startedAt,
    createdAt: normalizeTime(task.created_at),
    completedAt: normalizeTime(task.completed_at),
    templateSet: task.template_set || '',
    templateKeys: task.template_keys || [],
    tags: task.tags || [],
    severities: task.severities || [],
    scope: task.scope || [],
    excludePaths: task.exclude_paths || [],
    concurrency: task.concurrency || 0,
    maxDepth: task.max_depth || 0,
    timeout: task.timeout || 0,
  }
}
