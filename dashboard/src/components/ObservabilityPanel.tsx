import React from 'react'
import { Alert, Button, Card, Col, Row, Statistic, Typography } from 'antd'
import { ReloadOutlined } from '@ant-design/icons'
import { formatDateTime } from './common'
import { palette } from '../lib/design'
import { useSystemAlerts, useSystemMetrics } from '../hooks/observabilityQueries'

const { Text } = Typography

const formatBytes = (value: number) => {
  if (!value) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let size = value
  let index = 0
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024
    index += 1
  }
  return `${size.toFixed(index === 0 ? 0 : 1)} ${units[index]}`
}

/** 控制面运行指标与告警状态，数据来自 /system/metrics 与 /system/alerts。 */
const ObservabilityPanel: React.FC = () => {
  const metricsQuery = useSystemMetrics()
  const alertsQuery = useSystemAlerts()
  const metrics = metricsQuery.data
  const alerts = alertsQuery.data
  const firing = alerts?.firing || []
  const busy = metricsQuery.isFetching || alertsQuery.isFetching

  return (
    <Card
      title="运行指标与告警"
      style={{ marginBottom: 20 }}
      extra={(
        <Button
          size="small"
          icon={<ReloadOutlined />}
          loading={busy}
          onClick={() => {
            void metricsQuery.refetch()
            void alertsQuery.refetch()
          }}
        >
          刷新
        </Button>
      )}
    >
      <Row gutter={[16, 16]}>
        <Col xs={12} lg={6}>
          <Statistic title="运行任务" value={metrics?.running_tasks || 0} />
        </Col>
        <Col xs={12} lg={6}>
          <Statistic title="发现总数" value={metrics?.findings || 0} />
        </Col>
        <Col xs={12} lg={6}>
          <Statistic title="证据占用" value={formatBytes(metrics?.evidence_bytes || 0)} />
        </Col>
        <Col xs={12} lg={6}>
          <Statistic
            title="队列积压"
            value={metrics?.queue_backlog || 0}
            valueStyle={(metrics?.queue_backlog || 0) > 0 ? { color: palette.orange } : undefined}
          />
        </Col>
      </Row>
      <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
        <Col xs={12} lg={6}>
          <Statistic
            title="数据库连接"
            value={`${metrics?.pool_acquired || 0}/${metrics?.pool_total || 0}`}
          />
        </Col>
        <Col xs={12} lg={6}>
          <Statistic
            title="防护数据面"
            value={alerts?.shield_reachable ? '可达' : '不可达'}
            valueStyle={{ color: alerts?.shield_reachable ? palette.green : palette.label2 }}
          />
        </Col>
        <Col xs={12} lg={6}>
          <Statistic
            title="触发告警"
            value={firing.length}
            valueStyle={firing.length > 0 ? { color: palette.red } : { color: palette.green }}
          />
        </Col>
        <Col xs={12} lg={6}>
          <Statistic title="dead-man" value={alerts?.dead_man ? '已配置' : '未配置'} />
        </Col>
      </Row>

      <div style={{ marginTop: 16 }}>
        {firing.length === 0 ? (
          <Alert type="success" showIcon message="当前无触发中的告警" />
        ) : (
          firing.map((alert) => (
            <Alert
              key={alert.rule}
              type="warning"
              showIcon
              style={{ marginBottom: 8 }}
              message={alert.summary}
              description={`${alert.rule} · ${formatDateTime(alert.occurred_at)}`}
            />
          ))
        )}
        {alerts?.last_error && (
          <Alert
            type="error"
            showIcon
            style={{ marginTop: 8 }}
            message="告警指标采集失败"
            description={alerts.last_error}
          />
        )}
      </div>

      <Text type="secondary" style={{ display: 'block', marginTop: 8, fontSize: 12 }}>
        指标同时以 Prometheus 文本暴露在 /metrics；告警仅在状态变化时推送 webhook，dead-man 心跳按配置发送
      </Text>
    </Card>
  )
}

export default ObservabilityPanel
