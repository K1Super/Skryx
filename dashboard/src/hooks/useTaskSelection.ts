import { useCallback } from 'react'
import { useSearchParams } from 'react-router-dom'

/**
 * 任务维度筛选：把 task_id 写入 URL，刷新/分享后仍能保持所选任务。
 */
export function useTaskSelection(): [string | undefined, (taskId?: string) => void] {
  const [searchParams, setSearchParams] = useSearchParams()
  const taskId = searchParams.get('task_id') || undefined

  const setTaskId = useCallback((next?: string) => {
    const params = new URLSearchParams(searchParams)
    if (next) {
      params.set('task_id', next)
    } else {
      params.delete('task_id')
    }
    setSearchParams(params, { replace: true })
  }, [searchParams, setSearchParams])

  return [taskId, setTaskId]
}
