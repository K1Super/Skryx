import { useEffect } from 'react'
import { useQueryClient } from '@tanstack/react-query'

interface ChangeEvent {
  id: number
  table?: string
  op?: string
  resource_id?: string
  at?: string
}

// 数据库表到前端查询键的映射，事件到达后只失效相关查询。
const TABLE_QUERY_KEYS: Record<string, string[]> = {
  scan_tasks: ['scan-tasks', 'scan-status', 'scan-summary'],
  scan_results: ['scan-results', 'scan-summary', 'verifications', 'findings-stats', 'finding'],
  authorizations: ['authorizations', 'scan-tasks'],
  approvals: ['approvals'],
  verifications: ['verifications', 'scan-results', 'findings-stats', 'finding'],
  exploit_runs: ['exploit-runs', 'scan-results'],
  oast_interactions: ['oast-interactions'],
  replay_runs: ['replays'],
  shield_sites: ['shield-sites'],
  shield_hostnames: ['shield-sites'],
  shield_policies: ['shield-policies', 'shield-sites'],
}

/**
 * 订阅 /api/stream 的数据库变更事件，按表批量失效 TanStack Query 缓存。
 * EventSource 断线由浏览器自动重连并携带 Last-Event-ID；
 * 页面自身的 5 秒轮询在事件流不可用时继续兜底。
 */
export function useLiveEvents() {
  const queryClient = useQueryClient()

  useEffect(() => {
    if (typeof window === 'undefined' || typeof EventSource === 'undefined') {
      return
    }
    const source = new EventSource('/api/stream', { withCredentials: true })
    const pending = new Set<string>()
    let timer: number | undefined

    const flush = () => {
      timer = undefined
      pending.forEach((key) => {
        void queryClient.invalidateQueries({ queryKey: [key] })
      })
      pending.clear()
    }

    const handleChange = (event: Event) => {
      try {
        const payload = JSON.parse((event as MessageEvent<string>).data) as ChangeEvent
        const keys = TABLE_QUERY_KEYS[payload.table || '']
        if (!keys) return
        keys.forEach((key) => pending.add(key))
        if (timer === undefined) {
          timer = window.setTimeout(flush, 400)
        }
      } catch {
        // 忽略无法解析的事件，不影响后续消息。
      }
    }

    source.addEventListener('change', handleChange)
    return () => {
      source.removeEventListener('change', handleChange)
      source.close()
      if (timer !== undefined) {
        window.clearTimeout(timer)
      }
    }
  }, [queryClient])
}
