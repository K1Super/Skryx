import { useQuery } from '@tanstack/react-query'
import request from '../utils/request'

export interface SystemMetrics {
  running_tasks: number
  findings: number
  evidence_bytes: number
  oast_interactions: number
  queue_backlog: number
  pool_total: number
  pool_idle: number
  pool_acquired: number
  pool_empty_acquire: number
}

export interface SystemAlert {
  rule: string
  status: 'firing' | 'resolved'
  summary: string
  details?: Record<string, unknown>
  occurred_at: string
}

export interface SystemAlerts {
  enabled: boolean
  last_check?: string
  last_error?: string
  firing: SystemAlert[]
  shield_reachable: boolean
  dead_man: boolean
  queue_backlog_threshold: number
  evidence_quota_bytes: number
}

export function useSystemMetrics() {
  return useQuery({
    queryKey: ['system-metrics'],
    queryFn: () => request.get('/system/metrics') as Promise<SystemMetrics>,
    refetchInterval: 15000,
  })
}

export function useSystemAlerts() {
  return useQuery({
    queryKey: ['system-alerts'],
    queryFn: () => request.get('/system/alerts') as Promise<SystemAlerts>,
    refetchInterval: 15000,
  })
}
