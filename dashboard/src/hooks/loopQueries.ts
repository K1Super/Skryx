import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import request from '../utils/request'

export interface ProposalDiagnostic {
  line: number
  code: string
  message: string
  suggestion?: string
}

export interface ProposalDiagnosis {
  ok: boolean
  errors: ProposalDiagnostic[]
  warnings: string[]
  checked_at?: string
}

export type LoopProposalStatus = 'draft' | 'compiled' | 'observe' | 'active' | 'retired' | 'rejected'

export interface LoopProposal {
  id: string
  finding_id: string
  site_id: string
  policy_id: string
  title: string
  cwe?: string
  category?: string
  strategy: 'crs_threshold' | 'virtual_patch'
  status: LoopProposalStatus
  rule_id: number
  rule_text: string
  diagnosis: ProposalDiagnosis
  rule_diff?: string
  sample?: Record<string, unknown>
  version: number
  compiled_at?: string
  deployed_at?: string
  activated_at?: string
  retired_at?: string
  created_at: string
  updated_at: string
}

export interface LoopProposalListResponse {
  data: LoopProposal[]
  total: number
  page: number
  pageSize: number
}

export interface LoopProposalInput {
  finding_id: string
  site_id: string
  title?: string
}

export interface LoopReplayRun {
  id: string
  proposal_id: string
  site_id: string
  proposal_version: number
  status: 'running' | 'passed' | 'failed' | 'inconclusive'
  attack_total: number
  attack_blocked: number
  business_total: number
  business_blocked: number
  block_rate: number
  false_positive_rate: number
  min_attack: number
  min_business: number
  threshold_block: number
  threshold_fp: number
  detail?: Record<string, unknown>
  started_at: string
  finished_at?: string
  created_at: string
}

export interface ReplaySampleStats {
  attack: number
  business: number
  min_attack: number
  min_business: number
}

export interface ReplaySampleInput {
  kind: 'attack' | 'business'
  method: string
  path: string
  cwe?: string
  body?: string
  headers?: Record<string, string>
}

export interface CoverageRate {
  covered: number
  total: number
  rate: number
}

export interface LoopCWEStat {
  cwe: string
  title?: string
  proposals: number
  active: number
  observe: number
  replays: number
  passed: number
  block_rate: number
  false_positive_rate: number
  covered: boolean
  verifiable: boolean
}

export interface SiteLoopSummary {
  site_id: string
  site_name: string
  proposals: number
  active: number
  attack_samples: number
  business_samples: number
}

export interface LoopClosureStats {
  generated_at: string
  days: number
  protection: CoverageRate
  verification: CoverageRate
  effective_rate: number
  false_positive_rate: number
  proposal_total: number
  proposals_by_status: Record<string, number>
  replay: {
    runs: number
    passed: number
    failed: number
    inconclusive: number
    attack_total: number
    attack_blocked: number
    business_total: number
    business_blocked: number
  }
  by_cwe: LoopCWEStat[]
  by_site: SiteLoopSummary[]
}

export function useLoopProposals(page: number, pageSize: number, status?: string, siteID?: string) {
  return useQuery({
    queryKey: ['loop-proposals', page, pageSize, status, siteID],
    queryFn: () => request.get('/shield/proposals', {
      params: { page, page_size: pageSize, status: status || undefined, site_id: siteID || undefined },
    }) as Promise<LoopProposalListResponse>,
    refetchInterval: 10000,
  })
}

export function useLoopProposal(id: string | null) {
  return useQuery({
    queryKey: ['loop-proposal', id],
    enabled: Boolean(id),
    queryFn: () => request.get(`/shield/proposals/${id}`) as Promise<LoopProposal>,
  })
}

export function useCreateLoopProposal() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (input: LoopProposalInput) =>
      request.post('/shield/proposals', input) as Promise<LoopProposal>,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['loop-proposals'] })
    },
  })
}

export function useCompileLoopProposal() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (id: string) =>
      request.post(`/shield/proposals/${id}/compile`) as Promise<LoopProposal>,
    onSuccess: (proposal) => {
      void queryClient.invalidateQueries({ queryKey: ['loop-proposals'] })
      void queryClient.invalidateQueries({ queryKey: ['loop-proposal', proposal.id] })
    },
  })
}

export function useRejectLoopProposal() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) =>
      request.post(`/shield/proposals/${id}/reject`, { reason }) as Promise<LoopProposal>,
    onSuccess: (proposal) => {
      void queryClient.invalidateQueries({ queryKey: ['loop-proposals'] })
      void queryClient.invalidateQueries({ queryKey: ['loop-proposal', proposal.id] })
    },
  })
}

function useProposalAction(action: 'deploy' | 'promote' | 'retire') {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (id: string) =>
      request.post(`/shield/proposals/${id}/${action}`) as Promise<LoopProposal>,
    onSuccess: (proposal) => {
      void queryClient.invalidateQueries({ queryKey: ['loop-proposals'] })
      void queryClient.invalidateQueries({ queryKey: ['loop-proposal', proposal.id] })
    },
  })
}

export function useDeployLoopProposal() {
  return useProposalAction('deploy')
}

export function usePromoteLoopProposal() {
  return useProposalAction('promote')
}

export function useRetireLoopProposal() {
  return useProposalAction('retire')
}

export function useReplayLoopProposal() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ id, confirmUnsafe }: { id: string; confirmUnsafe?: boolean }) =>
      request.post(`/shield/proposals/${id}/replay`, {
        confirm_unsafe: Boolean(confirmUnsafe),
      }) as Promise<LoopReplayRun>,
    onSuccess: (run) => {
      void queryClient.invalidateQueries({ queryKey: ['loop-proposal', run.proposal_id] })
      void queryClient.invalidateQueries({ queryKey: ['loop-replays', run.proposal_id] })
    },
  })
}

export function useLoopReplays(proposalID: string | null) {
  return useQuery({
    queryKey: ['loop-replays', proposalID],
    enabled: Boolean(proposalID),
    queryFn: () => request.get(`/shield/proposals/${proposalID}/replays`, {
      params: { limit: 10 },
    }) as Promise<{ data: LoopReplayRun[] }>,
    refetchInterval: 10000,
  })
}

export function useReplaySampleStats(siteID?: string, cwe?: string) {
  return useQuery({
    queryKey: ['replay-samples', siteID, cwe],
    enabled: Boolean(siteID),
    queryFn: () => request.get(`/shield/sites/${siteID}/replay-samples`, {
      params: { cwe: cwe || undefined },
    }) as Promise<ReplaySampleStats>,
    refetchInterval: 30000,
  })
}

export function useImportReplaySamples() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ siteID, samples }: { siteID: string; samples: ReplaySampleInput[] }) =>
      request.post(`/shield/sites/${siteID}/replay-samples`, { samples }) as Promise<{ inserted: number }>,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['replay-samples'] })
    },
  })
}

export function useImportReplaySamplesFromEvents() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ siteID, limit }: { siteID: string; limit?: number }) =>
      request.post(`/shield/sites/${siteID}/replay-samples/from-events`, {
        limit: limit || undefined,
      }) as Promise<{ inserted: number }>,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['replay-samples'] })
    },
  })
}

export function useLoopStats(days: number) {
  return useQuery({
    queryKey: ['loop-stats', days],
    queryFn: () => request.get('/shield/loop/stats', {
      params: { days },
    }) as Promise<LoopClosureStats>,
    refetchInterval: 30000,
  })
}
