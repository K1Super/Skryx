import { useQuery } from '@tanstack/react-query'
import request from '../utils/request'

export interface TemplateItem {
  key: string
  id: string
  name: string
  source: string
  type: string
  category: string
  severity: string
  author: string
  description: string
  tags: string[]
  cwe: string
  cvss: number
  path: string
  file: string
}

export interface TemplateTagCount {
  name: string
  count: number
}

export interface TemplateFacets {
  total: number
  sources: Record<string, number>
  types: Record<string, number>
  severities: Record<string, number>
  tags: TemplateTagCount[]
}

export interface TemplateListResponse {
  data: TemplateItem[]
  total: number
  page: number
  pageSize: number
  facets: TemplateFacets
}

export interface TemplateListParams {
  source?: string
  type?: string
  search?: string
  severity?: string[]
  tags?: string[]
  page?: number
  pageSize?: number
}

/** 模板中心分页查询，筛选参数变化时自动重新请求。 */
export function useTemplateList(params: TemplateListParams) {
  return useQuery({
    queryKey: ['templates', params],
    queryFn: () => request.get('/templates', {
      params: {
        source: params.source,
        type: params.type,
        search: params.search || undefined,
        severity: params.severity?.length ? params.severity.join(',') : undefined,
        tags: params.tags?.length ? params.tags.join(',') : undefined,
        page: params.page,
        page_size: params.pageSize,
      },
    }) as Promise<TemplateListResponse>,
  })
}
