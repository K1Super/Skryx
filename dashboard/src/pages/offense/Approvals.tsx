import React, { useState } from 'react'
import { Button, Card, Modal, Select, Space, Tag, Typography, message } from 'antd'
import { CheckCircleOutlined, StopOutlined } from '@ant-design/icons'
import type { ColumnsType } from 'antd/es/table'
import { SkxTable, formatDateTime } from '../../components/common'
import { palette } from '../../lib/design'
import { extractErrorMessage } from '../../utils/request'
import {
  useApprovals, useApproveApproval, useRevokeApproval, type Approval,
} from '../../hooks/offenseQueries'

const { Text } = Typography

const STATUS_META: Record<string, { text: string; color: string }> = {
  pending: { text: '待确认', color: palette.orange },
  approved: { text: '已确认', color: palette.green },
  consumed: { text: '已使用', color: palette.label2 },
  expired: { text: '已过期', color: palette.label2 },
  revoked: { text: '已撤销', color: palette.red },
}

const actionLabel = (action: string) => {
  switch (action) {
    case 'exploit': return '受控利用'
    case 'verify_s2': return 'S2 验证'
    case 'verify_s3': return 'S3 验证'
    default: return action || '-'
  }
}

const limitSummary = (limits: Record<string, unknown>) => {
  const parts: string[] = []
  for (const [key, value] of Object.entries(limits || {})) {
    parts.push(`${key}=${Array.isArray(value) ? value.join(',') : String(value)}`)
  }
  return parts.length > 0 ? parts.join(' · ') : '无额外限制'
}

const Approvals: React.FC = () => {
  const [status, setStatus] = useState('')
  const [page, setPage] = useState(1)
  const query = useApprovals(status, page)
  const approve = useApproveApproval()
  const revoke = useRevokeApproval()
  const approvals = query.data?.data || []
  const total = query.data?.total || 0

  const confirmApprove = (record: Approval) => {
    Modal.confirm({
      title: '确认一次性审批',
      content: (
        <div style={{ lineHeight: 1.8 }}>
          <div>动作：{actionLabel(record.action)}</div>
          <div>对象：{record.subject_type} / {record.subject_id}</div>
          <div>限制：{limitSummary(record.limits)}</div>
          <div>过期时间：{formatDateTime(record.expires_at)}</div>
          <div style={{ color: palette.orange }}>确认后只能执行一次，执行范围变更即失效。</div>
        </div>
      ),
      okText: '确认放行',
      cancelText: '取消',
      centered: true,
      onOk: async () => {
        try {
          await approve.mutateAsync(record.id)
          message.success('审批已确认')
        } catch (error) {
          message.error(extractErrorMessage(error, '确认审批失败'))
          throw error
        }
      },
    })
  }

  const confirmRevoke = (record: Approval) => {
    Modal.confirm({
      title: '撤销审批',
      content: `撤销后该审批将无法执行：${record.subject_id}`,
      okText: '撤销',
      cancelText: '取消',
      okButtonProps: { danger: true },
      centered: true,
      onOk: async () => {
        try {
          await revoke.mutateAsync(record.id)
          message.success('审批已撤销')
        } catch (error) {
          message.error(extractErrorMessage(error, '撤销审批失败'))
          throw error
        }
      },
    })
  }

  const columns: ColumnsType<Approval> = [
    {
      title: '审批', dataIndex: 'id', key: 'id', width: 240, align: 'left',
      render: (id: string, row) => (
        <div style={{ minWidth: 0 }}>
          <Text strong>{actionLabel(row.action)}</Text>
          <div className="skx-caption-sm" style={{ marginTop: 2 }}>
            {id.slice(0, 18)}{id.length > 18 ? '…' : ''}
          </div>
        </div>
      ),
    },
    {
      title: '对象', key: 'subject', width: 260, align: 'left',
      render: (_, row) => (
        <Text code style={{ fontSize: 12 }}>
          {row.subject_type} / {row.subject_id.slice(0, 16)}…
        </Text>
      ),
    },
    {
      title: '限制', key: 'limits', align: 'left',
      render: (_, row) => <Text style={{ fontSize: 12 }}>{limitSummary(row.limits)}</Text>,
    },
    {
      title: '状态', dataIndex: 'status', key: 'status', width: 100,
      render: (value: string) => {
        const meta = STATUS_META[value] || { text: value || '-', color: palette.label2 }
        return <span className="skx-status" style={{ color: meta.color }}>{meta.text}</span>
      },
    },
    {
      title: '过期时间', dataIndex: 'expires_at', key: 'expires_at', width: 170,
      render: (value: string) => <Text style={{ fontSize: 12 }}>{formatDateTime(value)}</Text>,
    },
    {
      title: '操作', key: 'action', width: 170, fixed: 'right',
      render: (_, row) => (
        <Space size={4}>
          <Button
            type="link"
            size="small"
            icon={<CheckCircleOutlined />}
            disabled={row.status !== 'pending'}
            loading={approve.isPending && approve.variables === row.id}
            onClick={() => confirmApprove(row)}
          >
            确认
          </Button>
          <Button
            type="link"
            size="small"
            danger
            icon={<StopOutlined />}
            disabled={row.status !== 'pending' && row.status !== 'approved'}
            loading={revoke.isPending && revoke.variables === row.id}
            onClick={() => confirmRevoke(row)}
          >
            撤销
          </Button>
        </Space>
      ),
    },
  ]

  return (
    <Card>
      <div className="skx-list-toolbar">
        <Space wrap>
          <Select
            allowClear
            placeholder="全部状态"
            value={status || undefined}
            onChange={(value) => { setStatus(value || ''); setPage(1) }}
            style={{ width: 150 }}
            options={Object.entries(STATUS_META).map(([value, meta]) => ({ value, label: meta.text }))}
          />
          <Text type="secondary" style={{ fontSize: 12 }}>
            一次性审批绑定执行范围，确认后只能使用一次
          </Text>
        </Space>
        <Tag color="blue">S2/S3 高危动作</Tag>
      </div>

      <SkxTable
        dataSource={approvals}
        columns={columns}
        rowKey="id"
        loading={query.isLoading}
        pagination={{
          current: page,
          pageSize: 20,
          total,
          showTotal: (count) => `共 ${count} 条`,
          onChange: (nextPage) => setPage(nextPage),
        }}
        scroll={{ x: 1080 }}
        size="middle"
        bordered
        locale={{ emptyText: '暂无审批记录' }}
      />
    </Card>
  )
}

export default Approvals
