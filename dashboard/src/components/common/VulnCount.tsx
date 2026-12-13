import React from 'react'
import { palette } from '../../lib/design'
import { getSeverityColor } from './SeverityTag'

interface VulnCountProps {
  /** 漏洞数量 */
  count: number
  /** 最高严重度（用于决定颜色） */
  maxSeverity?: string
  /** 点击回调（数量大于 0 时启用） */
  onClick?: () => void
  /** 字号，默认 13 */
  fontSize?: number
}

/**
 * 漏洞数量：0 为中性灰，大于 0 时沿用最高严重度的语义色。
 */
const VulnCount: React.FC<VulnCountProps> = ({
  count,
  maxSeverity = '',
  onClick,
  fontSize = 13,
}) => {
  const color = count === 0 ? palette.label2 : getSeverityColor(maxSeverity)
  const clickable = count > 0 && Boolean(onClick)
  return (
    <span
      className="skx-num"
      style={{
        color,
        fontSize,
        fontWeight: 600,
        cursor: clickable ? 'pointer' : 'default',
      }}
      onClick={clickable ? onClick : undefined}
    >
      {count}
    </span>
  )
}

export default VulnCount
