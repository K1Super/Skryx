import React, { useMemo, useState } from 'react'
import {
  Button, Card, Input, Select, Space, Tag, Tooltip, Typography, message,
} from 'antd'
import { ExportOutlined, SearchOutlined } from '@ant-design/icons'
import type { ColumnsType } from 'antd/es/table'
import { useNavigate } from 'react-router-dom'
import { SkxTable, SeverityTag, formatDateTime } from '../../components/common'
import type { ScanResultItem } from '../../hooks/scanQueries'
import { confidenceOf, statusOf } from './vulnMeta'

const { Text } = Typography

interface VulnListViewProps {
  vulns: ScanResultItem[]
}

/**
 * 漏洞明细区：只负责筛选、浏览与导出，
 * 详情统一跳转到 /offense/findings/:id 路由页。
 */
const VulnListView: React.FC<VulnListViewProps> = ({ vulns }) => {
  const navigate = useNavigate()
  const [searchKeyword, setSearchKeyword] = useState('')
  const [severityFilter, setSeverityFilter] = useState<string[]>([])
  const [statusFilter, setStatusFilter] = useState<string | undefined>(undefined)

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
      if (statusFilter && (v.status || 'new') !== statusFilter) return false
      return true
    })
  }, [vulns, searchKeyword, severityFilter, statusFilter])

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
        <Button type="link" size="small" onClick={() => navigate(`/offense/findings/${record.id}`)}>
          详情
        </Button>
      ),
    },
  ]

  return (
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
              { value: 'new', label: '待验证' },
              { value: 'verifying', label: '验证中' },
              { value: 'verified', label: '已验证' },
              { value: 'exploitable', label: '可利用' },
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
  )
}

export default VulnListView
