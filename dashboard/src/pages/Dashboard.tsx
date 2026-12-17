import React, { useMemo } from 'react'
import {
  Alert, Button, Card, Col, Empty, Progress, Row, Statistic, Timeline, Typography,
} from 'antd'
import {
  ScanOutlined,
  BugOutlined,
  CheckCircleOutlined,
  ClockCircleOutlined,
  WarningOutlined,
  ReloadOutlined,
  PlusOutlined,
} from '@ant-design/icons'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import ReactECharts from 'echarts-for-react'
import request from '../utils/request'
import { SkxTable, SeverityTag, StatusTag } from '../components/common'
import PageActions from '../components/PageActions'
import { useScanResults, useScanStatus, useScanSummary, type ScanResultItem } from '../hooks/scanQueries'
import { mapTaskRow, type TaskListResponse, type TaskRow } from './scan/taskUtils'
import {
  palette,
  severityMeta,
  chartBase,
  chartCategoryAxis,
  chartValueAxis,
} from '../lib/design'

const { Text } = Typography

const HOUR = 3600_000
const TREND_HOURS = 24

/** 堆叠趋势使用可区分的红色层级，保证同屏可读 */
const TREND_SERIES = [
  { key: 'critical', label: '严重', color: '#c40018' },
  { key: 'high', label: '高危', color: '#e06c75' },
  { key: 'medium', label: '中危', color: '#a34f00' },
  { key: 'low', label: '低危', color: '#7a6000' },
  { key: 'info', label: '信息', color: '#0071ec' },
] as const

type TrendKey = (typeof TREND_SERIES)[number]['key']

function buildHourlyTrend(items: ScanResultItem[]) {
  const currentHour = new Date()
  currentHour.setMinutes(0, 0, 0)
  const end = currentHour.getTime() + HOUR
  const start = end - TREND_HOURS * HOUR

  const series: Record<TrendKey, number[]> = {
    critical: Array(TREND_HOURS).fill(0),
    high: Array(TREND_HOURS).fill(0),
    medium: Array(TREND_HOURS).fill(0),
    low: Array(TREND_HOURS).fill(0),
    info: Array(TREND_HOURS).fill(0),
  }

  items.forEach((item) => {
    const time = new Date(item.found_at).getTime()
    if (!Number.isFinite(time) || time < start || time >= end) return
    const index = Math.min(TREND_HOURS - 1, Math.floor((time - start) / HOUR))
    const key: TrendKey = item.severity in series ? (item.severity as TrendKey) : 'info'
    series[key][index] += 1
  })

  const labels = Array.from({ length: TREND_HOURS }, (_, index) => {
    const date = new Date(start + index * HOUR)
    return `${String(date.getHours()).padStart(2, '0')}:00`
  })

  const total = TREND_SERIES.reduce(
    (sum, item) => sum + series[item.key].reduce((left, right) => left + right, 0),
    0,
  )

  return { labels, series, total }
}

const Dashboard: React.FC = () => {
  const navigate = useNavigate()

  const statusQuery = useScanStatus({ refetchInterval: 5000 })
  const resultsQuery = useScanResults(undefined, { refetchInterval: 5000 })
  const summaryQuery = useScanSummary()
  const activeTasksQuery = useQuery({
    queryKey: ['scan-tasks', 'active'],
    queryFn: () => request.get('/scan/tasks', {
      params: { status: 'active', page: 1, page_size: 50 },
    }) as Promise<TaskListResponse>,
    refetchInterval: 5000,
  })

  const scanStatus = statusQuery.data ?? null
  const results = resultsQuery.data?.data || []
  const summary = summaryQuery.data
  const activeTasks: TaskRow[] = (activeTasksQuery.data?.data || []).map(mapTaskRow)
  const loading = statusQuery.isFetching || resultsQuery.isFetching
  const error = statusQuery.error ?? resultsQuery.error ?? summaryQuery.error
  const errorMessage = error ? (error as Error).message || '扫描引擎连接失败' : ''

  const refetchAll = () => {
    statusQuery.refetch()
    resultsQuery.refetch()
    summaryQuery.refetch()
    activeTasksQuery.refetch()
  }

  const cumulativeVulns = summary?.total_findings ?? 0
  const highRiskVulns = (summary?.critical_count ?? 0) + (summary?.high_count ?? 0)
  const scannedURLs = scanStatus?.stats?.ScannedURLs || 0
  const totalURLs = scanStatus?.stats?.TotalURLs || 0
  const scanProgress = totalURLs > 0 ? Math.round((scannedURLs / totalURLs) * 100) : 0
  const isRunning = scanStatus?.status === 'running'

  const trend = useMemo(() => buildHourlyTrend(results), [results])

  const trendOption = {
    ...chartBase,
    tooltip: { ...chartBase.tooltip, trigger: 'axis', axisPointer: { type: 'shadow' } },
    legend: { ...chartBase.legend, bottom: 0, data: TREND_SERIES.map((item) => item.label) },
    grid: { top: 16, bottom: 36, left: 8, right: 12, containLabel: true },
    xAxis: {
      ...chartCategoryAxis,
      data: trend.labels,
      axisLabel: { ...chartCategoryAxis.axisLabel, interval: 1 },
    },
    yAxis: chartValueAxis,
    series: TREND_SERIES.map((item) => ({
      name: item.label,
      type: 'bar',
      stack: 'total',
      barWidth: '56%',
      itemStyle: { color: item.color },
      data: trend.series[item.key],
    })),
  }

  const severityTextMap: Record<string, string> = {
    critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息',
  }

  const recentVulns = [...results]
    .sort((a, b) => new Date(b.found_at).getTime() - new Date(a.found_at).getTime())
    .slice(0, 5)

  const timelineItems = recentVulns.length > 0
    ? recentVulns.map((v) => ({
        color: severityMeta[v.severity]?.color || palette.label2,
        children: (
          <Text>
            发现{severityTextMap[v.severity] || v.severity}级漏洞 -
            <Text strong> {v.type} </Text>
            - 目标: <Text code>{v.url}</Text>
          </Text>
        ),
      }))
    : [{ color: palette.label3, children: <Text type="secondary">暂无安全事件，可前往“扫描任务”创建新任务</Text> }]

  return (
    <div>
      <PageActions>
        <Button icon={<PlusOutlined />} onClick={() => navigate('/offense/campaigns/new')}>新建扫描</Button>
        <Button icon={<ReloadOutlined />} onClick={refetchAll} loading={loading}>刷新</Button>
      </PageActions>

      {errorMessage && (
        <Alert
          type="error"
          showIcon
          message="扫描引擎连接失败"
          description={`${errorMessage}。请确认扫描引擎服务（端口 8082）已启动。`}
          style={{ marginBottom: 20 }}
          action={<Button size="small" onClick={refetchAll}>重试</Button>}
        />
      )}

      <Row gutter={[12, 12]} style={{ marginBottom: 20 }}>
        <Col xs={24} sm={12} lg={6}>
          <Card>
            <Statistic
              title="扫描状态"
              value={scanStatus?.status === 'running' ? '扫描中' : (scanStatus?.status || '空闲')}
              prefix={isRunning ? <ClockCircleOutlined /> : <CheckCircleOutlined />}
              valueStyle={{ color: isRunning ? palette.amber : palette.label }}
            />
            {isRunning && totalURLs > 0 && (
              <Progress
                percent={scanProgress}
                size="small"
                style={{ marginTop: 8 }}
                format={() => `${scannedURLs}/${totalURLs}`}
              />
            )}
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card>
            <Statistic
              title="已扫描 URL"
              value={scannedURLs}
              prefix={<ScanOutlined />}
              suffix={totalURLs > 0 ? `/ ${totalURLs}` : ''}
            />
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card>
            <Statistic
              title="累计发现漏洞"
              value={cumulativeVulns}
              prefix={<BugOutlined />}
              suffix="个"
            />
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card>
            <Statistic
              title="高危及以上未关闭"
              value={highRiskVulns}
              prefix={<WarningOutlined />}
              suffix="个"
              valueStyle={
                highRiskVulns > 0
                  ? { color: palette.red }
                  : { color: palette.green }
              }
            />
          </Card>
        </Col>
      </Row>

      <Row gutter={[12, 12]} style={{ marginBottom: 20 }}>
        <Col xs={24} lg={15}>
          <Card
            title="当前任务近 24 小时漏洞趋势"
            extra={<Text type="secondary" style={{ fontSize: 12 }}>新增 {trend.total} 个</Text>}
          >
            {trend.total === 0 ? (
              <div style={{ height: 300, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="近 24 小时暂无新增漏洞" />
              </div>
            ) : (
              <ReactECharts option={trendOption} style={{ height: 300 }} />
            )}
          </Card>
        </Col>
        <Col xs={24} lg={9}>
          <Card
            title="进行中任务"
            extra={
              <Button type="link" size="small" onClick={() => navigate('/offense/campaigns?status=active')}>
                全部任务
              </Button>
            }
          >
            {activeTasks.length === 0 ? (
              <div style={{ height: 300, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="当前没有进行中的任务" />
              </div>
            ) : (
              <div className="skx-active-list">
                {activeTasks.slice(0, 5).map((task) => (
                  <div className="skx-active-task" key={task.id}>
                    <div className="skx-active-task-top">
                      <span className="skx-active-task-name" title={task.name}>{task.name}</span>
                      <StatusTag status={task.rawStatus} />
                    </div>
                    <div className="skx-active-task-target" title={task.target}>{task.target}</div>
                    <div className="skx-table-progress">
                      <i style={{ width: `${task.progress}%` }} />
                    </div>
                    <div className="skx-active-task-meta">
                      <span>{task.progress}%（{task.scannedURLs}/{task.totalURLs}）</span>
                      <span>漏洞 {task.vulnCount}</span>
                    </div>
                  </div>
                ))}
                {activeTasks.length > 5 && (
                  <div className="skx-caption" style={{ paddingTop: 8 }}>
                    还有 {activeTasks.length - 5} 个任务进行中
                  </div>
                )}
              </div>
            )}
          </Card>
        </Col>
      </Row>

      <Row gutter={[12, 12]}>
        <Col xs={24} lg={12}>
          <Card
            title="当前任务最新漏洞"
            extra={
              <Button type="link" size="small" onClick={() => navigate('/offense/findings')}>
                查看全部
              </Button>
            }
          >
            {recentVulns.length === 0 ? (
              <Empty description="暂无漏洞数据" image={Empty.PRESENTED_IMAGE_SIMPLE} />
            ) : (
              <SkxTable
                dataSource={recentVulns}
                pagination={false}
                size="small"
                rowKey="id"
                columns={[
                  { title: '漏洞类型', dataIndex: 'type', key: 'type', ellipsis: true },
                  {
                    title: '危险等级', dataIndex: 'severity', key: 'severity', width: 90,
                    render: (sev: string) => <SeverityTag severity={sev} />,
                  },
                  { title: 'URL', dataIndex: 'url', key: 'url', ellipsis: true },
                ]}
              />
            )}
          </Card>
        </Col>
        <Col xs={24} lg={12}>
          <Card title="最近安全事件">
            <Timeline items={timelineItems.slice(0, 6)} />
          </Card>
        </Col>
      </Row>
    </div>
  )
}

export default Dashboard
