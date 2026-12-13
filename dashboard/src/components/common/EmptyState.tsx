import React from 'react'
import { Empty, Button } from 'antd'
import { PlusOutlined } from '@ant-design/icons'

interface EmptyStateProps {
  /** 主标题 */
  title?: string
  /** 副标题 */
  description?: string
  /** 新建按钮文案，传入则显示按钮 */
  actionText?: string
  /** 新建按钮回调 */
  onAction?: () => void
  /** 是否使用简洁插画，默认 false */
  simple?: boolean
}

/**
 * 统一空状态：插画 + 主副文案 + 单一主动作。
 */
const EmptyState: React.FC<EmptyStateProps> = ({
  title = '暂无数据',
  description,
  actionText,
  onAction,
  simple = false,
}) => {
  return (
    <div
      style={{
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        padding: '56px 0',
        textAlign: 'center',
      }}
    >
      <Empty
        image={simple ? Empty.PRESENTED_IMAGE_SIMPLE : undefined}
        description={
          <div>
            <div style={{ fontSize: 13, color: 'var(--skx-label)', marginBottom: 4 }}>{title}</div>
            {description && (
              <div style={{ fontSize: 12, color: 'var(--skx-label-2)' }}>{description}</div>
            )}
          </div>
        }
      >
        {actionText && onAction && (
          <Button type="primary" icon={<PlusOutlined />} onClick={onAction}>
            {actionText}
          </Button>
        )}
      </Empty>
    </div>
  )
}

export default EmptyState
