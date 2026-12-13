import React, { useMemo, useState } from 'react'
import {
  Alert, Button, Card, Col, Empty, Progress, Row, Spin, Statistic, Typography,
} from 'antd'
import { ArrowRightOutlined, ReloadOutlined } from '@ant-design/icons'
import { useSearchParams } from 'react-router-dom'
import ReactECharts from 'echarts-for-react'
import type { ColumnsType } from 'antd/es/table'
import TaskSelector from '../../components/TaskSelector'
import { useScanResults, type ScanResultItem } from '../../hooks/scanQueries'
import { SkxTable, SeverityTag, EmptyState } from '../../components/common'
import {
  palette,
  severityMeta,
  chartBase,
  chartCategoryAxis,
  chartValueAxis,
} from '../../lib/design'

const { Text } = Typography

interface VulnCompareViewProps {
  baseTaskId?: string
}

interface CompareRow {
  type: string
  severity: string
  before: number
  after: number
  fixed: number
  added: number
  fixRate: number | null
}

interface Comparison {
  before: number
  after: number
  fixed: number
  remain: number
  added: number
  fixRate: number
  rows: CompareRow[]
}

/** 漏洞指纹：同一类型、同一 URL、同一参数视为同一条漏洞 */
function fingerprint(v: ScanResultItem): string {
  return `${(v.type || '').trim().toLowerCase()}|${(v.url || '').trim()}|${(v.parameter || '').trim()}`
}

function compareResults(baseline: ScanResultItem[], retest: ScanResultItem[]): Comparison {
  const beforeMap = new Map<string, ScanResultItem>()
  baseline.forEach((v) => {
    const key = fingerprint(v)
    if (!beforeMap.has(key)) beforeMap.set(key, v)
  })
  const afterMap = new Map<string, ScanResultItem>()
  retest.forEach((v) => {
    const key = fingerprint(v)
    if (!afterMap.has(key)) afterMap.set(key, v)
  })

  const beforeKeys = Array.from(beforeMap.keys())
  const afterKeys = Array.from(afterMap.keys())
  const beforeSet = new Set(beforeKeys)
  const afterSet = new Set(afterKeys)
  const fixedKeys = beforeKeys.filter((key) => !afterSet.has(key))
  const remainKeys = beforeKeys.filter((key) => afterSet.has(key))
  const addedKeys = afterKeys.filter((key) => !beforeSet.has(key))

  const rowMap = new Map<string, CompareRow>()
  const rowOf = (type?: string) => {
    const name = type || '未分类'
    let row = rowMap.get(name)
    if (!row) {
      row = { type: name, severity: '', before: 0, after: 0, fixed: 0, added: 0, fixRate: null }
      rowMap.set(name, row)
    }
    return row
  }
  const raiseSeverity = (row: CompareRow, severity?: string) => {
    if ((severityMeta[severity || '']?.rank || 0) > (severityMeta[row.severity]?.rank || 0)) {
      row.severity = severity || 'info'
    }
  }

  beforeKeys.forEach((key) => {
    const vuln = beforeMap.get(key)!
    const row = rowOf(vuln.type)
    row.before += 1
    raiseSeverity(row, vuln.severity)
  })
  afterKeys.forEach((key) => {
    const vuln = afterMap.get(key)!
    const row = rowOf(vuln.type)
    row.after += 1
    raiseSeverity(row, vuln.severity)
  })
  fixedKeys.forEach((key) => {
    rowOf(beforeMap.get(key)!.type).fixed += 1
  })
  addedKeys.forEach((key) => {
    rowOf(afterMap.get(key)!.type).added += 1
  })

  const rows = Array.from(rowMap.values())
  rows.forEach((row) => {
    row.fixRate = row.before > 0 ? Math.round((row.fixed / row.before) * 100) : null
  })
  rows.sort((left, right) => (right.before + right.after) - (left.before + left.after))

  const before = beforeKeys.length
  const fixed = fixedKeys.length
  return {
    before,
    after: afterKeys.length,
    fixed,
    remain: remainKeys.length,
    added: addedKeys.length,
    fixRate: before > 0 ? Math.round((fixed / before) * 100) : 0,
    rows,
  }
}

/**
 * 修复对比视图：用基线任务与复测任务真实比对漏洞，计算已修复、仍存在与新增。
 */
const VulnCompareView: React.FC<VulnCompareViewProps> = ({ baseTaskId }) => {
  const [searchParams, setSearchParams] = useSearchParams()
  const [baselineId, setBaselineId] = useState<string | undefined>(
    () => searchParams.get('baseline') || baseTaskId || undefined,
  )
  const [retestId, setRetestId] = useState<string | undefined>(
    () => searchParams.get('retest') || undefined,
  )

  const baselineQuery = useScanResults(baselineId, { enabled: Boolean(baselineId), refetchInterval: false })
  const retestQuery = useScanResults(retestId, { enabled: Boolean(retestId), refetchInterval: false })

  const loading = Boolean(baselineId && baselineQuery.isLoading) || Boolean(retestId && retestQuery.isLoading)
  const error = baselineQuery.error || retestQuery.error
  const sameTask = Boolean(baselineId && retestId && baselineId === retestId)

  const comparison = useMemo(() => {
    if (!baselineId || !retestId || sameTask) return null
    if (!baselineQuery.data || !retestQuery.data) return null
    return compareResults(baselineQuery.data.data || [], retestQuery.data.data || [])
  }, [baselineId, retestId, sameTask, baselineQuery.data, retestQuery.data])

  const persist = (nextBaseline: string | undefined, nextRetest: string | undefined) => {
    const params = new URLSearchParams(searchParams)
    if (nextBaseline) params.set('baseline', nextBaseline)
    else params.delete('baseline')
    if (nextRetest) params.set('retest', nextRetest)
    else params.delete('retest')
    setSearchParams(params, { replace: true })
  }

  const handleBaselineChange = (taskId?: string) => {
    setBaselineId(taskId)
    persist(taskId, retestId)
  }

  const handleRetestChange = (taskId?: string) => {
    setRetestId(taskId)
    persist(baselineId, taskId)
  }

  const chartRows = comparison ? comparison.rows.slice(0, 10).slice().reverse() : []

  const chartOption = {
    ...chartBase,
    tooltip: { ...chartBase.tooltip, trigger: 'axis', axisPointer: { type: 'shadow' } },
    legend: { ...chartBase.legend, top: 0, right: 0, data: ['修复前', '复测后'] },
    grid: { top: 30, bottom: 8, left: 8, right: 16, containLabel: true },
    xAxis: chartValueAxis,
    yAxis: {
      ...chartCategoryAxis,
      data: chartRows.map((row) => row.type),
      axisLabel: {
        ...chartCategoryAxis.axisLabel,
        formatter: (value: string) => (value.length > 18 ? `${value.slice(0, 18)}…` : value),
      },
    },
    series: [
      {
        name: '修复前',
        type: 'bar',
        data: chartRows.map((row) => row.before),
        itemStyle: { color: palette.red, borderRadius: [0, 4, 4, 0] },
        barWidth: 9,
      },
      {
        name: '复测后',
        type: 'bar',
        data: chartRows.map((row) => row.after),
        itemStyle: { color: palette.accent, borderRadius: [0, 4, 4, 0] },
        barWidth: 9,
      },
    ],
  }

  const columns: ColumnsType<CompareRow> = [
    {
      title: '漏洞类型', dataIndex: 'type', key: 'type', width: 220,
      render: (type: string) => <Text strong>{type}</Text>,
    },
    {
      title: '最高等级', dataIndex: 'severity', key: 'severity', width: 100,
      render: (severity: string) => <SeverityTag severity={severity || 'info'} />,
    },
    {
      title: '修复前', dataIndex: 'before', key: 'before', width: 90,
      render: (count: number) => <Text className="skx-num">{count}</Text>,
    },
    {
      title: '复测后', dataIndex: 'after', key: 'after', width: 90,
      render: (count: number) => (
        <Text className="skx-num" style={{ color: count > 0 ? palette.red : palette.label }}>{count}</Text>
      ),
    },
    {
      title: '已修复', dataIndex: 'fixed', key: 'fixed', width: 90,
      render: (count: number) => (
        <Text className="skx-num" style={{ color: count > 0 ? palette.green : palette.label2 }}>{count}</Text>
      ),
    },
    {
      title: '新增', dataIndex: 'added', key: 'added', width: 90,
      render: (count: number) => (
        <Text className="skx-num" style={{ color: count > 0 ? palette.red : palette.label2 }}>{count}</Text>
      ),
    },
    {
      title: '修复率', dataIndex: 'fixRate', key: 'fixRate', width: 170,
      render: (rate: number | null) => (
        rate === null
          ? <Text type="secondary">-</Text>
          : <Progress percent={rate} size="small" status={rate === 100 ? 'success' : 'normal'} />
      ),
    },
  ]

  const selectors = (
    <Card style={{ marginBottom: 20 }}>
      <div className="skx-compare-bar">
        <div className="skx-compare-field">
          <span className="skx-compare-label">基线任务（修复前）</span>
          <TaskSelector
            value={baselineId}
            onChange={handleBaselineChange}
            placeholder="选择修复前的任务"
            style={{ width: '100%' }}
          />
        </div>
        <ArrowRightOutlined className="skx-compare-arrow" />
        <div className="skx-compare-field">
          <span className="skx-compare-label">复测任务（修复后）</span>
          <TaskSelector
            value={retestId}
            onChange={handleRetestChange}
            placeholder="选择修复后的任务"
            style={{ width: '100%' }}
          />
        </div>
        <Button
          icon={<ReloadOutlined />}
          onClick={() => { baselineQuery.refetch(); retestQuery.refetch() }}
          disabled={!baselineId || !retestId}
          loading={baselineQuery.isFetching || retestQuery.isFetching}
        >
          刷新
        </Button>
      </div>
    </Card>
  )

  let body: React.ReactNode
  if (error) {
    body = (
      <Alert
        type="error"
        showIcon
        message="扫描结果加载失败"
        description={(error as Error).message}
        action={(
          <Button size="small" onClick={() => { baselineQuery.refetch(); retestQuery.refetch() }}>
            重试
          </Button>
        )}
      />
    )
  } else if (sameTask) {
    body = <Alert type="warning" showIcon message="基线任务与复测任务相同，无法计算修复差异" />
  } else if (!baselineId || !retestId) {
    body = (
      <Card>
        <EmptyState
          title="选择两个任务开始对比"
          description="基线任务为修复前，复测任务为修复后；按漏洞类型、URL 与参数归并比对"
          simple
        />
      </Card>
    )
  } else if (loading) {
    body = <div style={{ textAlign: 'center', padding: 100 }}><Spin size="large" /></div>
  } else if (!comparison || (comparison.before === 0 && comparison.after === 0)) {
    body = (
      <Card>
        <EmptyState title="两个任务均无漏洞结果" description="请确认所选任务已完成扫描并产生结果" simple />
      </Card>
    )
  } else {
    const fixRateColor = comparison.before === 0
      ? palette.label
      : comparison.fixRate === 100
        ? palette.green
        : comparison.fixRate === 0
          ? palette.red
          : palette.label

    body = (
      <>
        <Row gutter={[12, 12]} style={{ marginBottom: 10 }}>
          <Col xs={12} lg={6}>
            <Card>
              <Statistic title="修复前漏洞" value={comparison.before} suffix="个" />
            </Card>
          </Col>
          <Col xs={12} lg={6}>
            <Card>
              <Statistic title="复测后漏洞" value={comparison.after} suffix="个" />
            </Card>
          </Col>
          <Col xs={12} lg={6}>
            <Card>
              <Statistic
                title="已修复"
                value={comparison.fixed}
                suffix="个"
                valueStyle={{ color: comparison.fixed > 0 ? palette.green : palette.label }}
              />
            </Card>
          </Col>
          <Col xs={12} lg={6}>
            <Card>
              <Statistic
                title="修复率"
                value={comparison.before === 0 ? '—' : comparison.fixRate}
                suffix={comparison.before === 0 ? undefined : '%'}
                valueStyle={{ color: fixRateColor }}
              />
            </Card>
          </Col>
        </Row>

        <div className="skx-compare-note">
          仍存在 {comparison.remain} 个 · 新增 {comparison.added} 个 · 按 漏洞类型 + URL + 参数 归并比对
        </div>

        <Card title="按漏洞类型的修复前后对比" extra={<Text type="secondary" style={{ fontSize: 12 }}>TOP 10</Text>} style={{ marginBottom: 20 }}>
          {chartRows.length === 0 ? (
            <Empty description="暂无可对比的类型" image={Empty.PRESENTED_IMAGE_SIMPLE} />
          ) : (
            <ReactECharts option={chartOption} style={{ height: 320 }} />
          )}
        </Card>

        <Card title="修复明细" style={{ marginBottom: 20 }}>
          <SkxTable
            dataSource={comparison.rows}
            columns={columns}
            rowKey="type"
            pagination={false}
            size="middle"
            bordered
            scroll={{ x: 900 }}
          />
        </Card>

        <Card>
          <div className="skx-section-title">对比结论</div>
          <div className="skx-compare-conclusion">
            <Text>
              基线任务共 <Text strong className="skx-num">{comparison.before}</Text> 个漏洞，复测后剩余{' '}
              <Text strong className="skx-num">{comparison.after}</Text> 个；已修复{' '}
              <Text strong className="skx-num" style={{ color: palette.green }}>{comparison.fixed}</Text> 个，
              仍存在 <Text strong className="skx-num">{comparison.remain}</Text> 个，新增{' '}
              <Text strong className="skx-num" style={{ color: comparison.added > 0 ? palette.red : palette.label }}>
                {comparison.added}
              </Text>{' '}
              个{comparison.before > 0 && (
                <>
                  ，修复率 <Text strong className="skx-num">{comparison.fixRate}%</Text>
                </>
              )}
            </Text>
          </div>
        </Card>
      </>
    )
  }

  return (
    <>
      {selectors}
      {body}
    </>
  )
}

export default VulnCompareView
