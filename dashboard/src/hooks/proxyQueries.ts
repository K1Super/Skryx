import { useQuery } from '@tanstack/react-query'
import request from '../utils/request'

export interface ProxyFlowItem {
  id: string
  method: string
  url: string
  host: string
  path: string
  status_code: number
  content_type: string
  request_size: number
  response_size: number
  duration_ms: number
  created_at: string
  has_request_body: boolean
  has_response_body: boolean
  req_headers?: Record<string, string>
  req_body?: string
  resp_headers?: Record<string, string>
  resp_body?: string
}

export interface ProxyFlowListResponse {
  data: ProxyFlowItem[]
  total: number
  page: number
  pageSize: number
  hosts: string[]
}

export interface ProxyStatus {
  listen_port: number
  mitm_enabled: boolean
  ca_cert: string
  retention: number
}

export interface ProxyFlowListParams {
  host?: string
  method?: string
  search?: string
  page?: number
  pageSize?: number
}

export function useProxyStatus() {
  return useQuery({
    queryKey: ['proxy-status'],
    queryFn: () => request.get('/proxy/status') as Promise<ProxyStatus>,
  })
}

export function useProxyFlows(params: ProxyFlowListParams) {
  return useQuery({
    queryKey: ['proxy-flows', params],
    queryFn: () => request.get('/proxy/flows', {
      params: {
        host: params.host,
        method: params.method,
        search: params.search || undefined,
        page: params.page,
        page_size: params.pageSize,
      },
    }) as Promise<ProxyFlowListResponse>,
    refetchInterval: 5000,
  })
}

export function useProxyFlowDetail(id?: string) {
  return useQuery({
    queryKey: ['proxy-flow', id],
    queryFn: () => request.get(`/proxy/flows/${id}`) as Promise<{ data: ProxyFlowItem }>,
    enabled: Boolean(id),
  })
}
