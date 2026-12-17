import { palette } from '../../lib/design'
import type { Verification } from '../../hooks/offenseQueries'

export const STATUS_META: Record<string, { text: string; color: string }> = {
  new: { text: '待验证', color: palette.orange },
  verifying: { text: '验证中', color: palette.orange },
  verified: { text: '已验证', color: palette.red },
  exploitable: { text: '可利用', color: palette.red },
  fixed: { text: '已修复', color: palette.green },
  false_positive: { text: '误报', color: palette.label2 },
}

export const CONFIDENCE_META: Record<string, { text: string; color: string }> = {
  certain: { text: '确定', color: palette.red },
  high: { text: '高', color: palette.orange },
  medium: { text: '中', color: palette.amber },
  low: { text: '低', color: palette.label2 },
}

export const VERIFY_META: Record<string, { text: string; color: string }> = {
  verified: { text: '已验证', color: palette.green },
  failed: { text: '未通过', color: palette.red },
  inconclusive: { text: '不确定', color: palette.orange },
  running: { text: '验证中', color: palette.accentText },
  pending: { text: '排队中', color: palette.accentText },
}

export const VERIFY_CLASS_LABEL: Record<string, string> = {
  sqli: 'SQL 注入',
  xss: 'XSS',
  ssrf: 'SSRF',
  rce: '命令执行',
}

export const statusOf = (status?: string) => STATUS_META[status || ''] || { text: '待验证', color: palette.orange }

export const confidenceOf = (confidence?: string) => (
  CONFIDENCE_META[confidence || ''] || { text: confidence || '-', color: palette.label2 }
)

/** 从验证结果中提取可展示摘要，避免直接渲染对象。 */
export const verificationSummary = (record: Verification) => {
  const summary = record.result?.summary
  if (typeof summary === 'string' && summary) return summary
  return record.error || '-'
}
