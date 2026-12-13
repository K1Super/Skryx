import { useQuery } from '@tanstack/react-query'
import request from '../utils/request'

export interface ReportSummary {
  critical_count: number
  high_count: number
  medium_count: number
  low_count: number
  info_count: number
  total_count: number
  risk_score: number
}

export interface ReportMeta {
  id: string
  task_id: string
  title: string
  task_name: string
  target: string
  summary: ReportSummary
  created_at: string
}

export interface ReportVulnerability {
  id: string
  type: string
  category: string
  severity: string
  url: string
  method: string
  parameter?: string
  payload?: string
  evidence?: string
  description?: string
  solution?: string
  reference?: string[]
  cvss?: number
  cwe?: string
  tags?: string[]
  found_at: string
}

export interface ReportStatistics {
  total_urls: number
  total_scanned_urls: number
  scan_duration: string
  vulns_by_category: Record<string, number>
  vulns_by_severity: Record<string, number>
  top_affected_urls: string[]
  vuln_density: number
  false_positive_rate: number
}

export interface ReportDetail {
  id: string
  task_id: string
  title: string
  task_name: string
  task_status: string
  task_type: string
  target: string
  task_created_at?: string
  task_started_at?: string
  task_completed_at?: string
  generated_at: string
  summary: ReportSummary
  statistics: ReportStatistics
  vulnerabilities: ReportVulnerability[]
}

export interface ReportListResponse {
  data: ReportMeta[]
  total: number
  page: number
  pageSize: number
}

export interface ReportListParams {
  taskId?: string
  page?: number
  pageSize?: number
}

export function useReportList(params: ReportListParams) {
  return useQuery({
    queryKey: ['reports', params],
    queryFn: () => request.get('/reports', {
      params: {
        task_id: params.taskId || undefined,
        page: params.page,
        page_size: params.pageSize,
      },
    }) as Promise<ReportListResponse>,
  })
}

export function useReportDetail(id?: string) {
  return useQuery({
    queryKey: ['report', id],
    queryFn: () => request.get(`/reports/${id}`) as Promise<{ data: ReportDetail }>,
    enabled: Boolean(id),
  })
}

/** 从报告摘要推导最高严重级别。 */
export function reportMaxSeverity(summary: ReportSummary): string {
  if (summary.critical_count > 0) return 'critical'
  if (summary.high_count > 0) return 'high'
  if (summary.medium_count > 0) return 'medium'
  if (summary.low_count > 0) return 'low'
  return 'info'
}
