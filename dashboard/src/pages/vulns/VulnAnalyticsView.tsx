import React from 'react'
import { Card, Col, Row } from 'antd'
import ReactECharts from 'echarts-for-react'
import type { FindingsStats } from '../../hooks/scanQueries'
import {
  palette,
  severityMeta,
  chartBase,
  chartCategoryAxis,
  chartValueAxis,
  chartGrid,
} from '../../lib/design'

interface VulnAnalyticsViewProps {
  stats: FindingsStats
}

/**
 * 漏洞概览区：严重度构成、类型分布与受影响 URL 排名，
 * 数据来自 /findings/stats 聚合端点，与列表默认任务口径一致。
 */
const VulnAnalyticsView: React.FC<VulnAnalyticsViewProps> = ({ stats }) => {
  const total = stats.total

  const severityData = [
    { severity: '严重', key: 'critical', count: stats.by_severity.critical || 0, color: severityMeta.critical.color },
    { severity: '高危', key: 'high', count: stats.by_severity.high || 0, color: severityMeta.high.color },
    { severity: '中危', key: 'medium', count: stats.by_severity.medium || 0, color: severityMeta.medium.color },
    { severity: '低危', key: 'low', count: stats.by_severity.low || 0, color: severityMeta.low.color },
    { severity: '信息', key: 'info', count: stats.by_severity.info || 0, color: severityMeta.info.color },
  ]

  const topTypes = stats.top_types || []
  const topCount = topTypes.reduce((sum, item) => sum + item.count, 0)
  const restCount = Math.max(total - topCount, 0)
  const typeData = [
    ...topTypes.map((item) => ({ name: item.key, count: item.count, itemStyle: undefined as { color: string } | undefined })),
    ...(restCount > 0
      ? [{ name: '其他', count: restCount, itemStyle: { color: palette.label2 } }]
      : []),
  ]

  const urlData = (stats.top_urls || []).map((item) => [item.key, item.count] as const)

  const typePieOption = {
    ...chartBase,
    tooltip: { ...chartBase.tooltip, trigger: 'item', formatter: '{b}: {c} ({d}%)' },
    series: [
      {
        type: 'pie',
        radius: ['44%', '68%'],
        data: typeData.map((d) => ({ value: d.count, name: d.name, itemStyle: d.itemStyle })),
        itemStyle: { borderColor: palette.white, borderWidth: 2 },
        label: { color: palette.label2, fontSize: 11, formatter: '{b}\n{d}%' },
        labelLine: { lineStyle: { color: palette.separatorStrong } },
      },
    ],
  }

  const urlBarOption = {
    ...chartBase,
    tooltip: { ...chartBase.tooltip, trigger: 'axis' },
    grid: { ...chartGrid, left: 220, bottom: 12 },
    xAxis: chartValueAxis,
    yAxis: { ...chartCategoryAxis, data: urlData.map((d) => d[0].slice(0, 30)) },
    series: [
      {
        type: 'bar',
        data: urlData.map((d) => d[1]),
        itemStyle: { color: palette.accent, borderRadius: [0, 4, 4, 0] },
        barWidth: '52%',
        label: { show: true, position: 'right', color: palette.label2, fontSize: 11 },
      },
    ],
  }

  return (
    <>
      <div className="skx-severity-strip">
        {severityData.map((d) => {
          const percent = total > 0 ? Math.round((d.count / total) * 100) : 0
          return (
            <div className="skx-severity-cell" key={d.key}>
              <div className="skx-severity-head">
                <span className="skx-severity-name">{d.severity}</span>
                <span className="skx-severity-count" style={{ color: d.count > 0 ? d.color : palette.label }}>
                  {d.count}
                </span>
              </div>
              <div className="skx-severity-track">
                <i style={{ width: `${percent}%`, background: d.color }} />
              </div>
              <div className="skx-severity-note">占比 {percent}%</div>
            </div>
          )
        })}
      </div>

      <Row gutter={[12, 12]}>
        <Col xs={24} lg={10}>
          <Card
            title="漏洞类型分布"
            extra={<span className="skx-caption">{stats.type_count} 类</span>}
          >
            <ReactECharts option={typePieOption} style={{ height: 340 }} />
          </Card>
        </Col>
        <Col xs={24} lg={14}>
          <Card
            title="受影响 URL TOP10"
            extra={<span className="skx-caption">TOP 10</span>}
          >
            <ReactECharts option={urlBarOption} style={{ height: 340 }} />
          </Card>
        </Col>
      </Row>
    </>
  )
}

export default VulnAnalyticsView
