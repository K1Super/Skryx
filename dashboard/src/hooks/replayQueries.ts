import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import request from '../utils/request'

export interface ReplayRun {
  id: string
  authz_id: string
  method: string
  url: string
  request_headers: Record<string, string>
  status_code: number
  response_headers: Record<string, string>
  duration_ms: number
  evidence_ref?: string
  error?: string
  created_at: string
}

export interface ReplayListResponse {
  data: ReplayRun[]
  total: number
  page: number
  pageSize: number
}

export interface CreateReplayInput {
  authz_id: string
  method: string
  url: string
  headers: Record<string, string>
}

export interface ReplayListParams {
  authzID?: string
  page: number
  pageSize: number
}

export function useReplays(params: ReplayListParams) {
  return useQuery({
    queryKey: ['replays', params],
    queryFn: () => request.get('/replays', {
      params: { authz_id: params.authzID, page: params.page, page_size: params.pageSize },
    }) as Promise<ReplayListResponse>,
    refetchInterval: 5000,
  })
}

export function useCreateReplay() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (input: CreateReplayInput) => request.post('/replays', input) as Promise<ReplayRun>,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['replays'] })
    },
  })
}
