import React, { useState } from 'react'
import {
  Alert, Button, Card, Col, Row, Select, Space, Statistic, Tag, Typography,
} from 'antd'
import { ReloadOutlined } from '@ant-design/icons'
import type { ColumnsType } from 'antd/es/table'
import PageActions from '../../components/PageActions'
import { SkxTable, formatDateTime } from '../../components/common'
import { palette } from '../../lib/design'
import { useLoopStats, type LoopCWEStat, type SiteLoopSummary } from '../../hooks/loopQueries'

const { Text } = Typography

const percent = (value: number | undefined, precision = 1) =>
  `${((value || 0) * 100).toFixed(precision)}%`

/** 闭环覆盖率报表：防护覆盖率只统计经过回放验证并已阻断的规则。 */
const ClosureCoverage: React.FC = () => {
  const [days, setDays] = useState(30)
  const statsQuery = useLoopStats(days)
  const stats = statsQuery.data

  const cweColumns: ColumnsType<LoopCWEStat> = [
    {
      title: '漏洞类', key: 'cwe', width: 190, align: 'left',
      render: (_, item) => (
        <Space size={8}>
          <Text strong>{item.cwe}</Text>
          {item.title && <Text type="secondary" style={{ fontSize: 12 }}>{item.title}</Text>}
        </Space>
      ),
    },
    {
      title: '覆盖', dataIndex: 'covered', key: 'covered', width: 90,
      render: (value: boolean) => (
        <Tag color={value ? 'green' : 'default'}>{value ? '已覆盖' : '未覆盖'}</Tag>
      ),
    },
    {
      title: '验证器', dataIndex: 'verifiable', key: 'verifiable', width: 90,
      render: (value: boolean) => (
        <Tag color={value ? 'blue' : 'default'}>{value ? '可验证' : '无验证器'}</Tag>
      ),
    },
    {
      title: '提案', dataIndex: 'proposals', key: 'proposals', width: 80,
      render: (value: number) => <Text className="skx-num">{value}</Text>,
    },
    {
      title: '活跃', dataIndex: 'active', key: 'active', width: 80,
      render: (value: number) => (
        <Text className="skx-num" style={{ color: value > 0 ? palette.green : palette.label2 }}>{value}</Text>
      ),
    },
    {
      title: '观测中', dataIndex: 'observe', key: 'observe', width: 80,
      render: (value: number) => <Text className="skx-num">{value}</Text>,
    },
    {
      title: '回放/通过', key: 'replays', width: 110,
      render: (_, item) => <Text className="skx-num">{item.replays}/{item.passed}</Text>,
    },
    {
      title: '攻击阻断率', dataIndex: 'block_rate', key: 'block_rate', width: 110,
      render: (value: number) => <Text className="skx-num">{percent(value)}</Text>,
    },
    {
      title: '业务误报率', dataIndex: 'false_positive_rate', key: 'false_positive_rate', width: 110,
      render: (value: number) => <Text className="skx-num">{percent(value, 2)}</Text>,
    },
  ]

  const siteColumns: ColumnsType<SiteLoopSummary> = [
    { title: '站点', dataIndex: 'site_name', key: 'site_name', width: 220 },
    {
      title: '提案/活跃', key: 'proposals', width: 120,
      render: (_, site) => <Text className="skx-num">{site.proposals}/{site.active}</Text>,
    },
    {
      title: '攻击样本', dataIndex: 'attack_samples', key: 'attack_samples', width: 120,
      render: (value: number) => <Tag color={value >= 100 ? 'green' : 'orange'}>{value}</Tag>,
    },
    {
      title: '业务样本', dataIndex: 'business_samples', key: 'business_samples', width: 120,
      render: (value: number) => <Tag color={value >= 500 ? 'green' : 'orange'}>{value}</Tag>,
    },
  ]

  const protection = stats?.protection
  const verification = stats?.verification
  const activeTotal = stats?.proposals_by_status?.active || 0

  return (
    <>
      <PageActions>
        <Select
          style={{ width: 130 }}
          value={days}
          onChange={setDays}
          options={[
            { value: 7, label: '近 7 天' },
            { value: 30, label: '近 30 天' },
            { value: 90, label: '近 90 天' },
          ]}
        />
        <Button
          icon={<ReloadOutlined />}
          loading={statsQuery.isFetching}
          onClick={() => statsQuery.refetch()}
        >
          刷新
        </Button>
      </PageActions>

      <Space direction="vertical" size={16} style={{ width: '100%' }}>
        <Alert
          type="info"
          showIcon
          message="统计口径"
          description="防护覆盖率只统计已 active（连续两次回放通过）规则覆盖的漏洞类；验证覆盖率按内置验证器（SQLi/XSS/SSRF/RCE）计算；有效率与误报率取窗口内全部回放样本加权，不用规则条数充数。"
        />

        <Row gutter={16}>
          <Col span={6}>
            <Card>
              <Statistic
                title="防护覆盖率"
                value={percent(protection?.rate)}
                suffix={`${protection?.covered || 0}/${protection?.total || 0}`}
              />
            </Card>
          </Col>
          <Col span={6}>
            <Card>
              <Statistic
                title="验证覆盖率"
                value={percent(verification?.rate)}
                suffix={`${verification?.covered || 0}/${verification?.total || 0}`}
              />
            </Card>
          </Col>
          <Col span={6}>
            <Card>
              <Statistic title="防护有效率" value={percent(stats?.effective_rate)} />
            </Card>
          </Col>
          <Col span={6}>
            <Card>
              <Statistic
                title="业务误报率"
                value={percent(stats?.false_positive_rate, 2)}
                valueStyle={{ color: (stats?.false_positive_rate || 0) > 0.001 ? palette.red : palette.green }}
              />
            </Card>
          </Col>
        </Row>

        <Card
          title="分漏洞类覆盖"
          extra={(
            <Text type="secondary" style={{ fontSize: 12 }}>
              活跃 {activeTotal} / 提案 {stats?.proposal_total || 0} · 回放 {stats?.replay?.runs || 0} 次（通过 {stats?.replay?.passed || 0}）
            </Text>
          )}
        >
          <SkxTable
            dataSource={stats?.by_cwe || []}
            columns={cweColumns}
            rowKey="cwe"
            pagination={false}
            size="middle"
            bordered
            loading={statsQuery.isFetching && !stats}
            scroll={{ x: 1040 }}
          />
        </Card>

        <Card
          title="站点闭环与样本"
          extra={stats?.generated_at && (
            <Text type="secondary" style={{ fontSize: 12 }}>
              生成于 {formatDateTime(stats.generated_at)}
            </Text>
          )}
        >
          <SkxTable
            dataSource={stats?.by_site || []}
            columns={siteColumns}
            rowKey="site_id"
            pagination={false}
            size="middle"
            bordered
            loading={statsQuery.isFetching && !stats}
            scroll={{ x: 700 }}
          />
        </Card>
      </Space>
    </>
  )
}

export default ClosureCoverage
