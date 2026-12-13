import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import request from '../utils/request'

export interface ScanStatusStats {
  TotalURLs: number
  ScannedURLs: number
  VulnFound: number
  ScanDuration: number
}

export interface ScanStatus {
  status: string
  currentTask: {
    id: string
    task_no?: number
    target: string
    name?: string
    started_at?: string
  } | null
  stats: ScanStatusStats
  vulnCount: number
  uptime: string
}

export interface ScanSummary {
  total_tasks: number
  active_tasks: number
  total_findings: number
  critical_count: number
  high_count: number
  medium_count: number
  low_count: number
  info_count: number
}

export interface ScanResultItem {
  id: string
  task_id: string
  type: string
  category: string
  severity: string
  url: string
  method: string
  parameter: string
  payload: string
  evidence: string
  description: string
  solution: string
  reference?: string[]
  cvss?: number
  cwe?: string
  confidence?: string
  status?: string
  status_updated_at?: string
  found_at: string
  tags?: string[]
}

export interface ScanResults {
  data: ScanResultItem[]
  total: number
}

interface QueryOptions {
  refetchInterval?: number | false
  enabled?: boolean
}

/** 扫描引擎状态，默认 5 秒轮询。 */
export function useScanStatus(options: QueryOptions = {}) {
  return useQuery({
    queryKey: ['scan-status'],
    queryFn: () => request.get('/scan/status') as Promise<ScanStatus>,
    refetchInterval: 5000,
    ...options,
  })
}

/** 扫描结果，默认 5 秒轮询；不传 taskId 时查询最新任务。 */
export function useScanResults(taskId?: string, options: QueryOptions = {}) {
  return useQuery({
    queryKey: ['scan-results', taskId || 'latest'],
    queryFn: () => request.get(
      '/scan/results',
      taskId ? { params: { task_id: taskId } } : undefined,
    ) as Promise<ScanResults>,
    refetchInterval: 5000,
    ...options,
  })
}

/** 全量扫描汇总，供总览展示真实累计数据。 */
export function useScanSummary(options: QueryOptions = {}) {
  return useQuery({
    queryKey: ['scan-summary'],
    queryFn: () => request.get('/scan/summary') as Promise<ScanSummary>,
    refetchInterval: 15000,
    ...options,
  })
}

/** 更新单条漏洞的处置状态并刷新结果与汇总。 */
export function useUpdateResultStatus() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ resultId, status }: { resultId: string; status: string }) =>
      request.patch(`/scan/results/${resultId}/status`, { status }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scan-results'] })
      queryClient.invalidateQueries({ queryKey: ['scan-summary'] })
    },
  })
}
