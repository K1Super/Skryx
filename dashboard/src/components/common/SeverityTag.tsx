import React from 'react'
import { severityMeta } from '../../lib/design'

/**
 * 漏洞严重度：以语义文字直陈等级，颜色仅作辅助信号。
 */
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'

interface SeverityTagProps {
  severity: string
  /** 是否显示等级文本，默认 true */
  showText?: boolean
}

const SeverityTag: React.FC<SeverityTagProps> = ({ severity, showText = true }) => {
  const cfg = severityMeta[severity] || severityMeta.info
  return (
    <span className="skx-status skx-num" style={{ color: cfg.color }}>
      {showText ? cfg.text : severity.toUpperCase()}
    </span>
  )
}

/** 从漏洞列表中获取最高严重度 */
export const getMaxSeverity = (vulns: Array<{ severity?: string }>): string => {
  let maxSeverity = 'info'
  let maxRank = 0
  vulns.forEach((vuln) => {
    const rank = severityMeta[vuln.severity || '']?.rank || 0
    if (rank > maxRank) {
      maxRank = rank
      maxSeverity = vuln.severity || 'info'
    }
  })
  return maxSeverity
}

/** 获取严重度对应语义色 */
export const getSeverityColor = (severity: string): string => {
  return severityMeta[severity]?.color || severityMeta.info.color
}

export default SeverityTag
