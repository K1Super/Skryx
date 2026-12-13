import React, { useMemo, useState } from 'react'
import {
  Button, Card, Descriptions, Drawer, Empty, Input, Select, Space, Tag, Tooltip,
  Typography, message,
} from 'antd'
import { ExportOutlined, SearchOutlined } from '@ant-design/icons'
import type { ColumnsType } from 'antd/es/table'
import { SkxTable, SeverityTag, formatDateTime } from '../../components/common'
import { palette } from '../../lib/design'
import { useUpdateResultStatus, type ScanResultItem } from '../../hooks/scanQueries'

const { Text, Paragraph } = Typography

interface VulnListViewProps {
  vulns: ScanResultItem[]
}

const STATUS_META: Record<string, { text: string; color: string }> = {
  unverified: { text: '待确认', color: palette.orange },
  confirmed: { text: '已确认', color: palette.red },
  fixed: { text: '已修复', color: palette.green },
  false_positive: { text: '误报', color: palette.label2 },
}

const CONFIDENCE_META: Record<string, { text: string; color: string }> = {
  certain: { text: '确定', color: palette.red },
  high: { text: '高', color: palette.orange },
  medium: { text: '中', color: palette.amber },
  low: { text: '低', color: palette.label2 },
}

const statusOf = (status?: string) => STATUS_META[status || ''] || { text: '待确认', color: palette.orange }

const confidenceOf = (confidence?: string) => CONFIDENCE_META[confidence || ''] || { text: confidence || '-', color: palette.label2 }

/**
 * 漏洞明细区：只负责筛选、浏览与查看详情，
 * 任务上下文与概览分析由工作台统一提供。
 */
const VulnListView: React.FC<VulnListViewProps> = ({ vulns }) => {
  const [detailOpen, setDetailOpen] = useState(false)
  const [selectedVuln, setSelectedVuln] = useState<ScanResultItem | null>(null)
  const [searchKeyword, setSearchKeyword] = useState('')
  const [severityFilter, setSeverityFilter] = useState<string[]>([])
  const [statusFilter, setStatusFilter] = useState<string | undefined>(undefined)
  const updateStatus = useUpdateResultStatus()

  const filteredVulns = useMemo(() => {
    return vulns.filter((v) => {
      const keyword = searchKeyword.trim().toLowerCase()
      if (keyword) {
        const matched =
          (v.type || '').toLowerCase().includes(keyword) ||
          (v.url || '').toLowerCase().includes(keyword) ||
          (v.payload || '').toLowerCase().includes(keyword) ||
          (v.parameter || '').toLowerCase().includes(keyword) ||
          (v.id || '').toLowerCase().includes(keyword)
        if (!matched) return false
      }
      if (severityFilter.length > 0 && !severityFilter.includes(v.severity)) return false
      if (statusFilter && (v.status || 'unverified') !== statusFilter) return false
      return true
    })
  }, [vulns, searchKeyword, severityFilter, statusFilter])

  const changeStatus = (status: string) => {
    if (!selectedVuln) return
    updateStatus.mutate({ resultId: selectedVuln.id, status }, {
      onSuccess: () => {
        message.success('漏洞状态已更新')
        setSelectedVuln({ ...selectedVuln, status })
      },
      onError: (err: any) => {
        message.error(err?.response?.data?.error || '更新漏洞状态失败')
      },
    })
  }

  const handleExport = () => {
    if (filteredVulns.length === 0) {
      message.warning('暂无可导出的漏洞数据')
      return
    }
    const blob = new Blob([JSON.stringify(filteredVulns, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = `vulnerabilities-${new Date().toISOString().slice(0, 10)}.json`
    anchor.click()
    URL.revokeObjectURL(url)
    message.success(`已导出 ${filteredVulns.length} 条漏洞`)
  }

  const openDetail = (vuln: ScanResultItem) => {
    setSelectedVuln(vuln)
    setDetailOpen(true)
  }

  const columns: ColumnsType<ScanResultItem> = [
    {
      title: '漏洞', dataIndex: 'type', key: 'type', width: 240, align: 'left',
      render: (type: string, row) => (
        <div style={{ minWidth: 0 }}>
          <Text strong>{type || '未分类'}</Text>
          <div className="skx-caption-sm" style={{ marginTop: 2 }}>
            {row.id ? `${row.id.slice(0, 18)}${row.id.length > 18 ? '…' : ''}` : '-'}
          </div>
        </div>
      ),
    },
    {
      title: '危险等级', dataIndex: 'severity', key: 'severity', width: 80,
      render: (severity: string) => <SeverityTag severity={severity} />,
    },
    {
      title: '状态', dataIndex: 'status', key: 'status', width: 80,
      render: (status?: string) => {
        const item = statusOf(status)
        return <span className="skx-status" style={{ color: item.color }}>{item.text}</span>
      },
    },
    {
      title: '影响 URL', dataIndex: 'url', key: 'url', width: 300, align: 'left',
      render: (url: string, row) => (
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
          <Tag style={{ margin: 0, flexShrink: 0 }}>{row.method || 'GET'}</Tag>
          <Tooltip title={url}>
            <Text
              code
              style={{
                flex: 1,
                minWidth: 0,
                display: 'block',
                fontSize: 12,
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                whiteSpace: 'nowrap',
              }}
            >
              {url || '-'}
            </Text>
          </Tooltip>
        </div>
      ),
    },
    {
      title: '参数', dataIndex: 'parameter', key: 'parameter', width: 100,
      render: (parameter: string) => (
        parameter ? <Text code>{parameter}</Text> : <Text type="secondary">-</Text>
      ),
    },
    {
      title: '置信度', dataIndex: 'confidence', key: 'confidence', width: 80,
      render: (confidence?: string) => {
        const item = confidenceOf(confidence)
        return <span className="skx-status" style={{ color: item.color }}>{item.text}</span>
      },
    },
    {
      title: '发现时间', dataIndex: 'found_at', key: 'found_at', width: 160,
      render: (foundAt: string) => <Text style={{ fontSize: 12 }}>{formatDateTime(foundAt)}</Text>,
    },
    {
      title: '操作', key: 'action', width: 70, fixed: 'right',
      render: (_, record) => (
        <Button type="link" size="small" onClick={() => openDetail(record)}>
          详情
        </Button>
      ),
    },
  ]

  return (
    <>
      <Card>
        <div className="skx-list-toolbar">
          <Space wrap>
            <Input
              placeholder="搜索漏洞类型/URL/Payload/参数/ID"
              allowClear
              prefix={<SearchOutlined />}
              value={searchKeyword}
              onChange={(event) => setSearchKeyword(event.target.value)}
              style={{ width: 320 }}
            />
            <Select
              mode="multiple"
              allowClear
              placeholder="按严重度筛选"
              value={severityFilter}
              onChange={setSeverityFilter}
              style={{ minWidth: 200 }}
              options={[
                { value: 'critical', label: <SeverityTag severity="critical" /> },
                { value: 'high', label: <SeverityTag severity="high" /> },
                { value: 'medium', label: <SeverityTag severity="medium" /> },
                { value: 'low', label: <SeverityTag severity="low" /> },
                { value: 'info', label: <SeverityTag severity="info" /> },
              ]}
            />
            <Select
              allowClear
              placeholder="全部状态"
              value={statusFilter}
              onChange={setStatusFilter}
              style={{ width: 140 }}
              options={[
                { value: 'unverified', label: '待确认' },
                { value: 'confirmed', label: '已确认' },
                { value: 'fixed', label: '已修复' },
                { value: 'false_positive', label: '误报' },
              ]}
            />
          </Space>

          <Space wrap>
            <Text type="secondary" style={{ fontSize: 12 }}>
              共 {filteredVulns.length} / {vulns.length} 条
            </Text>
            <Button
              icon={<ExportOutlined />}
              onClick={handleExport}
              disabled={filteredVulns.length === 0}
            >
              导出
            </Button>
          </Space>
        </div>

        <SkxTable
          dataSource={filteredVulns}
          columns={columns}
          rowKey="id"
          pagination={{
            pageSize: 15,
            showTotal: (count) => `共 ${count} 条`,
            showSizeChanger: true,
            showQuickJumper: true,
          }}
          scroll={{ x: 1110 }}
          size="middle"
          bordered
          locale={{ emptyText: '没有匹配的漏洞' }}
        />
      </Card>

      <Drawer
        title={selectedVuln ? selectedVuln.type || '漏洞详情' : '漏洞详情'}
        width={760}
        open={detailOpen}
        onClose={() => setDetailOpen(false)}
        footer={<Button onClick={() => setDetailOpen(false)}>关闭</Button>}
      >
        {selectedVuln && (
          <div>
            <div className="skx-vuln-detail-head">
              <SeverityTag severity={selectedVuln.severity} />
              <span className="skx-status" style={{ color: statusOf(selectedVuln.status).color }}>
                {statusOf(selectedVuln.status).text}
              </span>
              <Text copyable className="skx-caption">{selectedVuln.id}</Text>
            </div>

            <Descriptions bordered column={2} size="small">
              <Descriptions.Item label="漏洞类型">{selectedVuln.type || '-'}</Descriptions.Item>
              <Descriptions.Item label="CVSS 评分">{selectedVuln.cvss || '-'}</Descriptions.Item>
              <Descriptions.Item label="影响 URL" span={2}>
                <Text code copyable>{selectedVuln.url || '-'}</Text>
              </Descriptions.Item>
              <Descriptions.Item label="HTTP 方法">{selectedVuln.method || 'GET'}</Descriptions.Item>
              <Descriptions.Item label="漏洞参数">{selectedVuln.parameter || '-'}</Descriptions.Item>
              <Descriptions.Item label="置信度">{confidenceOf(selectedVuln.confidence).text}</Descriptions.Item>
              <Descriptions.Item label="CWE 编号">{selectedVuln.cwe || '-'}</Descriptions.Item>
              <Descriptions.Item label="发现时间" span={2}>
                {formatDateTime(selectedVuln.found_at)}
              </Descriptions.Item>
              {selectedVuln.tags && selectedVuln.tags.length > 0 && (
                <Descriptions.Item label="标签" span={2}>
                  <Space size={4} wrap>
                    {selectedVuln.tags.map((tag) => <Tag key={tag}>{tag}</Tag>)}
                  </Space>
                </Descriptions.Item>
              )}
            </Descriptions>

            <section className="skx-vuln-detail-section">
              <div className="skx-section-title">处置状态</div>
              <Space wrap style={{ marginTop: 8 }}>
                {[
                  { value: 'confirmed', label: '确认漏洞' },
                  { value: 'false_positive', label: '标记误报' },
                  { value: 'fixed', label: '标记已修复' },
                  { value: 'unverified', label: '重置待确认' },
                ].map((item) => (
                  <Button
                    key={item.value}
                    size="small"
                    disabled={selectedVuln.status === item.value}
                    loading={updateStatus.isPending && updateStatus.variables?.status === item.value}
                    onClick={() => changeStatus(item.value)}
                  >
                    {item.label}
                  </Button>
                ))}
              </Space>
            </section>

            <section className="skx-vuln-detail-section">
              <div className="skx-section-title">Payload 与证据</div>
              {selectedVuln.payload && (
                <>
                  <div className="skx-caption" style={{ marginTop: 8 }}>攻击 Payload</div>
                  <pre className="skx-pre-dark">{selectedVuln.payload}</pre>
                </>
              )}
              {selectedVuln.evidence && (
                <>
                  <div className="skx-caption" style={{ marginTop: 12 }}>漏洞证据</div>
                  <pre className="skx-pre">{selectedVuln.evidence}</pre>
                </>
              )}
              {!selectedVuln.payload && !selectedVuln.evidence && (
                <Empty description="无 Payload 和证据数据" image={Empty.PRESENTED_IMAGE_SIMPLE} />
              )}
            </section>

            <section className="skx-vuln-detail-section">
              <div className="skx-section-title">漏洞描述</div>
              <Paragraph style={{ marginTop: 8, whiteSpace: 'pre-wrap' }}>
                {selectedVuln.description || '暂无描述'}
              </Paragraph>
            </section>

            <section className="skx-vuln-detail-section">
              <div className="skx-section-title">修复建议</div>
              <Paragraph style={{ marginTop: 8, whiteSpace: 'pre-wrap' }}>
                {selectedVuln.solution || '暂无修复建议'}
              </Paragraph>
            </section>

            {selectedVuln.reference && selectedVuln.reference.length > 0 && (
              <section className="skx-vuln-detail-section">
                <div className="skx-section-title">参考链接</div>
                <Space direction="vertical" size={4} style={{ marginTop: 8 }}>
                  {selectedVuln.reference.map((reference) => (
                    <a key={reference} href={reference} target="_blank" rel="noreferrer">
                      {reference}
                    </a>
                  ))}
                </Space>
              </section>
            )}
          </div>
        )}
      </Drawer>
    </>
  )
}

export default VulnListView
