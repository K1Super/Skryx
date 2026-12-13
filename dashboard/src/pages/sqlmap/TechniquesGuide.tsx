/**
 * TechniquesGuide - 6 大注入技术指南
 *
 * 调用 GET /api/sqlmap/metadata/techniques 获取技术元数据
 * 渲染为 6 张大卡片：原理、典型 payload、适用场景
 */

import React from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Card, Row, Col, Typography, Tag, Spin, Empty, Tooltip, Statistic,
} from 'antd'
import {
  ThunderboltOutlined, CodeOutlined, AimOutlined, ClockCircleOutlined,
  BranchesOutlined, DatabaseOutlined,
} from '@ant-design/icons'
import request from '../../utils/request'
import {
  TechniqueInfo, SQLMAP_API,
} from './constants'

const { Title, Paragraph, Text } = Typography

// 6 个技术对应的图标
const TECHNIQUE_ICON: Record<string, React.ReactNode> = {
  B: <AimOutlined style={{ fontSize: 24 }} />,
  E: <CodeOutlined style={{ fontSize: 24 }} />,
  I: <BranchesOutlined style={{ fontSize: 24 }} />,
  S: <DatabaseOutlined style={{ fontSize: 24 }} />,
  T: <ClockCircleOutlined style={{ fontSize: 24 }} />,
  U: <ThunderboltOutlined style={{ fontSize: 24 }} />,
}

export default function TechniquesGuide() {
  const techniquesQuery = useQuery({
    queryKey: ['sqlmap-techniques'],
    queryFn: () => request.get(SQLMAP_API.TECHNIQUES) as Promise<{ techniques?: TechniqueInfo[] }>,
  })
  const techniques = techniquesQuery.data?.techniques ?? []
  const loading = techniquesQuery.isLoading

  if (loading) {
    return (
      <div style={{ textAlign: 'center', padding: 80 }}>
        <Spin tip="加载技术列表..." />
      </div>
    )
  }

  if (techniques.length === 0) {
    return <Empty description="无技术数据" />
  }

  return (
    <div>
      <Card size="small" style={{ marginBottom: 12 }}>
        <Statistic
          title="SQLMap 支持的注入技术"
          value={techniques.length}
          prefix={<ThunderboltOutlined style={{ color: 'var(--skx-label-2)' }} />}
          suffix="种"
        />
      </Card>

      <Row gutter={[12, 12]}>
        {techniques.map((tech) => {
          return (
            <Col key={tech.id} xs={24} md={12} lg={8}>
              <Card
                hoverable
                style={{ height: '100%' }}
                styles={{ body: { padding: 20 } }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 12 }}>
                  <div
                    style={{
                      width: 44,
                      height: 44,
                      borderRadius: '50%',
                      background: 'var(--skx-fill)',
                      color: 'var(--skx-label-2)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                    }}
                  >
                    {TECHNIQUE_ICON[tech.code]}
                  </div>
                  <div>
                    <Title level={5} style={{ margin: 0 }}>
                      {tech.cn_name}
                    </Title>
                    <Text type="secondary" style={{ fontSize: 11 }}>
                      {tech.name}
                    </Text>
                  </div>
                  <Tag style={{ marginLeft: 'auto', fontWeight: 600 }}>
                    {tech.code}
                  </Tag>
                </div>

                <Paragraph>
                  <Text strong>原理: </Text>
                  <br />
                  <Text>{tech.description}</Text>
                </Paragraph>

                <Paragraph>
                  <Text strong>典型 Payload: </Text>
                  <pre className="skx-pre" style={{ maxHeight: 140 }}>
                    {tech.example}
                  </pre>
                </Paragraph>

                <Paragraph>
                  <Text strong>适用场景: </Text>
                  <br />
                  <Text type="secondary">{tech.scenario}</Text>
                </Paragraph>

                <Tooltip title={`Payload 定义文件: ${tech.payload_dir}`}>
                  <Tag style={{ fontSize: 10, marginTop: 8 }}>
                    {tech.payload_dir.split('/').pop()}
                  </Tag>
                </Tooltip>
              </Card>
            </Col>
          )
        })}
      </Row>
    </div>
  )
}
