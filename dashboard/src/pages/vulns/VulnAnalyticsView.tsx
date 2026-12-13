import React from 'react'
import { Card, Col, Row } from 'antd'
import ReactECharts from 'echarts-for-react'
import type { ScanResultItem } from '../../hooks/scanQueries'
import {
  palette,
  severityMeta,
  chartBase,
  chartCategoryAxis,
  chartValueAxis,
  chartGrid,
} from '../../lib/design'

interface VulnAnalyticsViewProps {
  vulns: ScanResultItem[]
}

/**
 * 漏洞概览区：严重度构成、类型分布与受影响 URL 排名，
 * 由工作台统一渲染，不再作为独立视图。
 */
const VulnAnalyticsView: React.FC<VulnAnalyticsViewProps> = ({ vulns }) => {
  const total = vulns.length

  const severityData = [
    { severity: '严重', key: 'critical', count: vulns.filter((v) => v.severity === 'critical').length, color: severityMeta.critical.color },
    { severity: '高危', key: 'high', count: vulns.filter((v) => v.severity === 'high').length, color: severityMeta.high.color },
    { severity: '中危', key: 'medium', count: vulns.filter((v) => v.severity === 'medium').length, color: severityMeta.medium.color },
    { severity: '低危', key: 'low', count: vulns.filter((v) => v.severity === 'low').length, color: severityMeta.low.color },
    { severity: '信息', key: 'info', count: vulns.filter((v) => v.severity === 'info').length, color: severityMeta.info.color },
  ]

  const typeMap: Record<string, number> = {}
  vulns.forEach((v) => {
    const type = v.type || '未分类'
    typeMap[type] = (typeMap[type] || 0) + 1
  })
  const sortedTypes = Object.entries(typeMap).sort((left, right) => right[1] - left[1])
  const topTypes = sortedTypes.slice(0, 7)
  const restCount = sortedTypes.slice(7).reduce((sum, [, count]) => sum + count, 0)
  const typeData = [
    ...topTypes.map(([name, count]) => ({ name, count, itemStyle: undefined as { color: string } | undefined })),
    ...(restCount > 0
      ? [{ name: '其他', count: restCount, itemStyle: { color: palette.label2 } }]
      : []),
  ]

  const urlMap: Record<string, number> = {}
  vulns.forEach((v) => {
    const url = v.url || '未知'
    urlMap[url] = (urlMap[url] || 0) + 1
  })
  const urlData = Object.entries(urlMap)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)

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
            extra={<span className="skx-caption">{typeData.length} 类</span>}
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
