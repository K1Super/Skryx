import React from 'react'
import { Alert, Button, Card, Col, Descriptions, Row, Spin, Statistic, Tag, Typography } from 'antd'
import { CheckCircleOutlined, ReloadOutlined } from '@ant-design/icons'
import { useQuery } from '@tanstack/react-query'
import request from '../../utils/request'
import { useScanStatus, type ScanStatus } from '../../hooks/scanQueries'
import ObservabilityPanel from '../../components/ObservabilityPanel'
import { palette } from '../../lib/design'

const { Text } = Typography

interface SystemConfig {
  version: string
  log_level: string
  bind_host: string
  api_port: number
  proxy_port: number
  concurrency: number
  max_tasks: number
  retry_times: number
  max_depth: number
  timeout: number
  max_pages: number
  rate_limit: number
  nuclei_rate_limit: number
  nuclei_concurrency: number
  report_retention: number
  templates_dir: string
  official_templates_dir: string
  dashboard_port: number
}

/** 系统设置：展示引擎实时状态与真实运行配置，配置变更由 config.yaml 与环境变量驱动。 */
const Settings: React.FC = () => {
  const statusQuery = useScanStatus({ refetchInterval: 10000 })
  const configQuery = useQuery({
    queryKey: ['system-config'],
    queryFn: () => request.get('/system/config') as Promise<{ data: SystemConfig }>,
    refetchInterval: 30000,
  })

  const status = (statusQuery.data || null) as ScanStatus | null
  const config = configQuery.data?.data
  const loading = statusQuery.isLoading || configQuery.isLoading
  const configError = configQuery.error as Error | null

  return (
    <div style={{ maxWidth: 900 }}>
      {loading ? (
        <div style={{ textAlign: 'center', padding: 60 }}><Spin size="large" /></div>
      ) : (
        <>
          <Card title="引擎实时状态" style={{ marginBottom: 20 }}>
            <Row gutter={[16, 16]}>
              <Col xs={12} lg={6}>
                <Statistic
                  title="引擎状态"
                  value={status?.status === 'running' ? '运行中' : (status?.status || '空闲')}
                  prefix={<CheckCircleOutlined />}
                  valueStyle={{ color: status?.status === 'running' ? palette.green : palette.label2 }}
                />
              </Col>
              <Col xs={12} lg={6}>
                <Statistic title="运行时长" value={status?.uptime || '-'} />
              </Col>
              <Col xs={12} lg={6}>
                <Statistic title="已扫描 URL" value={status?.stats?.ScannedURLs || 0} suffix={`/ ${status?.stats?.TotalURLs || 0}`} />
              </Col>
              <Col xs={12} lg={6}>
                <Statistic
                  title="漏洞总数"
                  value={status?.vulnCount || 0}
                  valueStyle={(status?.vulnCount || 0) > 0 ? { color: palette.red } : { color: palette.green }}
                />
              </Col>
            </Row>
            {status?.currentTask && (
              <div style={{ marginTop: 16 }}>
                <Text type="secondary">当前任务：</Text>
                <Tag>{status.currentTask.name}</Tag>
                <Text type="secondary" style={{ marginLeft: 8 }}>{status.currentTask.target}</Text>
              </div>
            )}
          </Card>

          <ObservabilityPanel />

          <Card
            title="运行配置"
            extra={(
              <Button
                size="small"
                icon={<ReloadOutlined />}
                loading={configQuery.isFetching}
                onClick={() => configQuery.refetch()}
              >
                刷新
              </Button>
            )}
          >
            {configError && (
              <Alert
                type="error"
                showIcon
                message="配置读取失败"
                description={`${configError.message}。请确认扫描引擎服务已启动`}
                style={{ marginBottom: 16 }}
              />
            )}

            {config && (
              <Descriptions bordered column={2} size="small">
                <Descriptions.Item label="控制台版本">{__APP_VERSION__}</Descriptions.Item>
                <Descriptions.Item label="引擎版本">{config.version}</Descriptions.Item>
                <Descriptions.Item label="日志级别">{config.log_level}</Descriptions.Item>
                <Descriptions.Item label="监听地址">{config.bind_host}</Descriptions.Item>
                <Descriptions.Item label="管理台端口">{config.dashboard_port}</Descriptions.Item>
                <Descriptions.Item label="API 端口">{config.api_port}</Descriptions.Item>
                <Descriptions.Item label="代理端口">{config.proxy_port}</Descriptions.Item>
                <Descriptions.Item label="默认并发">{config.concurrency}</Descriptions.Item>
                <Descriptions.Item label="最大任务数">{config.max_tasks}</Descriptions.Item>
                <Descriptions.Item label="最大爬取深度">{config.max_depth}</Descriptions.Item>
                <Descriptions.Item label="请求超时">{config.timeout} 秒</Descriptions.Item>
                <Descriptions.Item label="单任务最大页面">{config.max_pages}</Descriptions.Item>
                <Descriptions.Item label="默认请求速率">{config.rate_limit} req/s</Descriptions.Item>
                <Descriptions.Item label="重试次数">{config.retry_times}</Descriptions.Item>
                <Descriptions.Item label="报告保留条数">{config.report_retention}</Descriptions.Item>
                <Descriptions.Item label="Nuclei 速率">{config.nuclei_rate_limit} req/s</Descriptions.Item>
                <Descriptions.Item label="Nuclei 并发">{config.nuclei_concurrency}</Descriptions.Item>
                <Descriptions.Item label="自定义模板目录" span={2}>{config.templates_dir}</Descriptions.Item>
                <Descriptions.Item label="官方模板目录" span={2}>{config.official_templates_dir}</Descriptions.Item>
              </Descriptions>
            )}

            <Text type="secondary" style={{ display: 'block', marginTop: 12, fontSize: 12 }}>
              配置由 config.yaml 与环境变量加载，修改后需重启扫描引擎生效；数据库口令等敏感项不在此展示
            </Text>
          </Card>
        </>
      )}
    </div>
  )
}

export default Settings
