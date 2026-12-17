import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import request from '../utils/request'

export type VerificationStatus = 'pending' | 'running' | 'verified' | 'failed' | 'inconclusive'
export type VerificationClass = 'sqli' | 'xss' | 'ssrf' | 'rce'

export interface Verification {
  id: string
  finding_id: string
  authz_id?: string
  class: VerificationClass | string
  verifier: string
  status: VerificationStatus
  result: Record<string, unknown>
  error?: string
  evidence_ref?: string
  started_at?: string
  finished_at?: string
  created_at: string
}

export interface ApprovalsResponse {
  data: Approval[]
  total: number
  page: number
  pageSize: number
}

export type ApprovalStatus = 'pending' | 'approved' | 'consumed' | 'expired' | 'revoked'

export interface Approval {
  id: string
  subject_type: string
  subject_id: string
  action: string
  limits: Record<string, unknown>
  approved_by?: string
  approved_at?: string
  expires_at: string
  used_at?: string
  status: ApprovalStatus
  created_at: string
}

export interface ExploitRun {
  id: string
  finding_id: string
  authz_id?: string
  approval_id?: string
  capability: 'S2' | 'S3'
  module: string
  status: 'pending_approval' | 'approved' | 'running' | 'succeeded' | 'failed' | 'aborted'
  params: Record<string, unknown>
  limits: Record<string, unknown>
  output_ref?: string
  error?: string
  started_at?: string
  finished_at?: string
  created_at: string
}

/** 触发一次非破坏性验证；成功后刷新漏洞列表与验证历史。 */
export function useVerifyFinding() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (findingId: string) =>
      request.post(`/findings/${findingId}/verify`) as Promise<Verification>,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scan-results'] })
      queryClient.invalidateQueries({ queryKey: ['verifications'] })
      queryClient.invalidateQueries({ queryKey: ['findings-stats'] })
      queryClient.invalidateQueries({ queryKey: ['finding'] })
    },
  })
}

/** 某个 finding 的验证历史。 */
export function useVerifications(findingId?: string, enabled = true) {
  return useQuery({
    queryKey: ['verifications', findingId],
    queryFn: () => request.get(`/findings/${findingId}/verifications`, {
      params: { limit: 20 },
    }) as Promise<{ data: Verification[] }>,
    enabled: Boolean(findingId) && enabled,
  })
}

export function useApprovals(status: string, page: number, pageSize = 20) {
  return useQuery({
    queryKey: ['approvals', status, page, pageSize],
    queryFn: () => request.get('/approvals', {
      params: {
        ...(status ? { status } : {}),
        page,
        page_size: pageSize,
      },
    }) as Promise<ApprovalsResponse>,
    refetchInterval: 10000,
  })
}

export function useApproveApproval() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (approvalId: string) =>
      request.post(`/approvals/${approvalId}/approve`) as Promise<Approval>,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['approvals'] }),
  })
}

export function useRevokeApproval() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (approvalId: string) =>
      request.post(`/approvals/${approvalId}/revoke`) as Promise<{ status: string }>,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['approvals'] }),
  })
}

/** 查询 finding 的利用运行历史。 */
export function useExploitRuns(findingId?: string, enabled = true) {
  return useQuery({
    queryKey: ['exploit-runs', findingId],
    queryFn: () => request.get(`/findings/${findingId}/exploit-runs`, {
      params: { limit: 20 },
    }) as Promise<{ data: ExploitRun[] }>,
    enabled: Boolean(findingId) && enabled,
  })
}

/** 通过会话 Cookie 下载证据正文，由后端写入审计。 */
export function downloadEvidence(evidenceId: string) {
  const anchor = document.createElement('a')
  anchor.href = `/api/evidence/${evidenceId}/content`
  anchor.rel = 'noreferrer'
  document.body.appendChild(anchor)
  anchor.click()
  anchor.remove()
}
