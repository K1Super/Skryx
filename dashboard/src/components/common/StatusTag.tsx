import React from 'react'
import { statusMeta } from '../../lib/design'

interface StatusTagProps {
  status: string
  /** 自定义文案，不传则用默认映射 */
  text?: string
}

/**
 * 任务状态：文字直陈，不使用胶囊按钮外观。
 */
const StatusTag: React.FC<StatusTagProps> = ({ status, text }) => {
  const cfg = statusMeta[status] || statusMeta.idle
  return (
    <span className="skx-status" style={{ color: cfg.color }}>
      {text || cfg.text}
    </span>
  )
}

export default StatusTag
