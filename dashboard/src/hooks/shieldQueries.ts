import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import request from '../utils/request'

export interface ShieldHostname {
  hostname: string
  site_id: string
  verification_token?: string
  verified_at?: string
  last_checked_at?: string
  last_error?: string
  created_at: string
}

export interface ShieldPolicy {
  id: string
  name: string
  paranoia_level: number
  inbound_threshold: number
  outbound_threshold: number
  request_body_limit: number
  response_body_limit: number
  rate_limit_per_second: number
  response_check: boolean
  rule_exclusions: string[]
  version: number
  created_at: string
  updated_at: string
}

export interface ShieldSite {
  id: string
  name: string
  upstream_url: string
  tls_mode: 'off' | 'static' | 'acme'
  policy_id: string
  mode: 'observe' | 'block'
  fail_mode: 'open' | 'closed'
  enabled: boolean
  version: number
  hostnames: ShieldHostname[]
  policy?: ShieldPolicy
  created_at: string
  updated_at: string
}

export interface ShieldSiteInput {
  name: string
  upstream_url: string
  tls_mode: string
  policy_id?: string
  mode: string
  fail_mode: string
  enabled: boolean
  hostnames: string[]
  confirm_block?: boolean
}

export interface ShieldSiteListResponse {
  data: ShieldSite[]
  total: number
  page: number
  pageSize: number
}

export interface ShieldRuleHit {
  rule_id: number
  message?: string
  severity?: string
  data?: string
}

export interface ShieldEvent {
  id: string
  site_id: string
  request_id?: string
  client_ip?: string
  method: string
  path: string
  action: 'pass' | 'detected' | 'blocked' | 'rate_limited' | 'error'
  inbound_score: number
  outbound_score: number
  rules: ShieldRuleHit[]
  cwe?: string[]
  duration_ms: number
  request_bytes: number
  response_bytes: number
  sampled: boolean
  sample_rate: number
  detail?: Record<string, unknown>
  occurred_at: string
  created_at: string
}

export interface ShieldEventListResponse {
  data: ShieldEvent[]
  next: { before: string; before_id: string } | null
}

export interface ShieldEventParams {
  siteID?: string
  action?: string
  before?: string
  beforeID?: string
  limit?: number
}

export function useShieldEvents(params: ShieldEventParams) {
  return useQuery({
    queryKey: ['shield-events', params],
    queryFn: () => request.get('/shield/events', {
      params: {
        site_id: params.siteID || undefined,
        action: params.action || undefined,
        before: params.before || undefined,
        before_id: params.beforeID || undefined,
        limit: params.limit || 50,
      },
    }) as Promise<ShieldEventListResponse>,
    refetchInterval: 10000,
  })
}

export function useShieldSites(page: number, pageSize = 20) {
  return useQuery({
    queryKey: ['shield-sites', page, pageSize],
    queryFn: () => request.get('/shield/sites', {
      params: { page, page_size: pageSize },
    }) as Promise<ShieldSiteListResponse>,
    refetchInterval: 10000,
  })
}

export function useShieldPolicies() {
  return useQuery({
    queryKey: ['shield-policies'],
    queryFn: () => request.get('/shield/policies') as Promise<{ data: ShieldPolicy[] }>,
    refetchInterval: 30000,
  })
}

export function useCreateShieldSite() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (input: ShieldSiteInput) => request.post('/shield/sites', input) as Promise<ShieldSite>,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['shield-sites'] })
    },
  })
}

export function useUpdateShieldSite() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ siteID, input }: { siteID: string; input: ShieldSiteInput }) =>
      request.patch(`/shield/sites/${siteID}`, input) as Promise<ShieldSite>,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['shield-sites'] })
      void queryClient.invalidateQueries({ queryKey: ['shield-site'] })
    },
  })
}

export function useDeleteShieldSite() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (siteID: string) => request.delete(`/shield/sites/${siteID}`) as Promise<{ status: string }>,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['shield-sites'] })
    },
  })
}

export function useVerifyShieldHostname() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ siteID, hostname, method }: { siteID: string; hostname: string; method: string }) =>
      request.post(`/shield/sites/${siteID}/verify`, { hostname, method }) as Promise<ShieldHostname>,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['shield-sites'] })
    },
  })
}
