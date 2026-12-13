/**
 * InjectionCard - 单个注入点展示卡片
 *
 * 展示 sqlmapapi /scan/<id>/data 返回的 TECHNIQUES content_type
 * 单个 injection 包含: title (注入点)、参数、payload、技术、DBMS
 */

import React from 'react'
import { Card, Tag, Typography, Collapse, Empty, Tooltip, Space } from 'antd'
import { BugOutlined, CodeOutlined } from '@ant-design/icons'

const { Text, Paragraph } = Typography

export interface InjectionTechnique {
  technique?: string
  title?: string
  payload?: string
  where?: number
  vector?: string
  matchRatio?: number
  [k: string]: unknown
}

export interface InjectionInfo {
  title?: string
  data?: InjectionTechnique[]
  [k: string]: unknown
}

interface InjectionCardProps {
  injection: InjectionInfo
}

export default function InjectionCard({ injection }: InjectionCardProps) {
  const title = (injection.title as string) || '未知注入点'
  const techniques = injection.data || []

  return (
    <Card
      size="small"
      style={{ marginBottom: 12, borderLeft: '2px solid var(--skx-separator-strong)' }}
      title={
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <BugOutlined style={{ color: 'var(--skx-label-2)' }} />
          <Text strong>{title}</Text>
        </div>
      }
    >
      {techniques.length === 0 ? (
        <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="无技术详情" />
      ) : (
        <Collapse
          size="small"
          items={techniques.map((t, idx) => {
            const techName = (t.technique as string) || '未知'
            // 取首字母作为技术代码
            const code = techName.charAt(0).toUpperCase()
            return {
              key: idx,
              label: (
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <Tag>{code}</Tag>
                  <Text>{techName}</Text>
                  {t.matchRatio !== undefined && (
                    <Tooltip title="匹配率">
                      <Tag>{((t.matchRatio as number) * 100).toFixed(1)}%</Tag>
                    </Tooltip>
                  )}
                </div>
              ),
              children: (
                <div style={{ fontSize: 12 }}>
                  {t.title && (
                    <Paragraph style={{ marginBottom: 4 }}>
                      <Text type="secondary">注入点: </Text>
                      <Text code>{t.title}</Text>
                    </Paragraph>
                  )}
                  {t.payload && (
                    <Paragraph style={{ marginBottom: 4 }}>
                      <Space>
                        <CodeOutlined />
                        <Text type="secondary">Payload: </Text>
                      </Space>
                      <pre className="skx-pre" style={{ maxHeight: 160 }}>
                        {t.payload as string}
                      </pre>
                    </Paragraph>
                  )}
                  {t.vector && (
                    <Paragraph style={{ marginBottom: 4 }}>
                      <Text type="secondary">Vector: </Text>
                      <Text code style={{ fontSize: 11 }}>{t.vector as string}</Text>
                    </Paragraph>
                  )}
                  {(t as any).where !== undefined && (
                    <Paragraph style={{ marginBottom: 0 }}>
                      <Text type="secondary">Where: </Text>
                      <Tag>{(t as any).where}</Tag>
                    </Paragraph>
                  )}
                </div>
              ),
            }
          })}
        />
      )}
    </Card>
  )
}
