import React, { useEffect, useState } from 'react'
import {
  Alert, Button, Card, Descriptions, Drawer, Input, Select, Space, Tag, Typography, message,
} from 'antd'
import { DownloadOutlined, ReloadOutlined } from '@ant-design/icons'
import type { ColumnsType } from 'antd/es/table'
import { useLocation, useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import PageActions from '../../components/PageActions'
import { SkxTable, formatDateTime } from '../../components/common'
import { palette } from '../../lib/design'
import request, { extractErrorMessage } from '../../utils/request'
import { useCreateReplay, useReplays, type ReplayRun } from '../../hooks/replayQueries'

const { Text } = Typography

const REPLAY_METHODS = ['GET', 'HEAD', 'OPTIONS'].map((value) => ({ value, label: value }))

interface ActiveAuthorization {
  id: string
  asset_value?: string
  not_after: string
}

interface ReplayPrefill {
  url?: string
  method?: string
  headers?: Record<string, string>
}

function parseHeaderText(text: string): Record<string, string> | null {
  const headers: Record<string, string> = {}
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('#')) {
      continue
    }
    const index = line.indexOf(':')
    if (index <= 0) {
      return null
    }
    const key = line.slice(0, index).trim()
    const value = line.slice(index + 1).trim()
    if (!key) {
      return null
    }
    headers[key] = value
  }
  return headers
}

function formatHeaders(headers?: Record<string, string>): string {
  const entries = Object.entries(headers || {}).sort(([left], [right]) => left.localeCompare(right))
  if (entries.length === 0) {
    return '无'
  }
  return entries.map(([key, value]) => `${key}: ${value}`).join('\n')
}

function statusColor(code: number): string {
  if (code >= 500) return palette.red
  if (code >= 400) return palette.orange
  if (code >= 300) return palette.accentText
  if (code >= 200) return palette.green
  return palette.label2
}

/** 请求重放工作台：只看历史与发起只读重放，证据通过证据链接下载。 */
const Replay: React.FC = () => {
  const location = useLocation()
  const navigate = useNavigate()
  const [authzID, setAuthzID] = useState<string | undefined>(undefined)
  const [method, setMethod] = useState('GET')
  const [targetURL, setTargetURL] = useState('')
  const [headerText, setHeaderText] = useState('')
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [detail, setDetail] = useState<ReplayRun | null>(null)

  const authorizationsQuery = useQuery({
    queryKey: ['authorizations', 'active'],
    queryFn: () => request.get('/authorizations', {
      params: { status: 'active', page: 1, pageSize: 200 },
    }) as Promise<{ data: ActiveAuthorization[] }>,
  })
  const listQuery = useReplays({ page, pageSize })
  const createReplay = useCreateReplay()
  const activeAuthorizations = authorizationsQuery.data?.data || []
  const runs = listQuery.data?.data || []
  const total = listQuery.data?.total || 0

  useEffect(() => {
    const prefill = location.state as ReplayPrefill | null
    if (!prefill) {
      return
    }
    if (prefill.method) {
      setMethod(REPLAY_METHODS.some((item) => item.value === prefill.method) ? prefill.method : 'GET')
    }
    if (prefill.url) {
      setTargetURL(prefill.url)
    }
    if (prefill.headers) {
      setHeaderText(formatHeaders(prefill.headers))
    }
    navigate(location.pathname, { replace: true, state: null })
  }, [location.state, location.pathname, navigate])

  const submit = async () => {
    if (!authzID) {
      message.warning('请选择授权记录')
      return
    }
    if (!targetURL.trim()) {
      message.warning('请输入目标 URL')
      return
    }
    const headers = parseHeaderText(headerText)
    if (headers === null) {
      message.warning('请求头格式应为每行 Key: Value')
      return
    }
    try {
      const run = await createReplay.mutateAsync({
        authz_id: authzID,
        method,
        url: targetURL.trim(),
        headers,
      })
      if (run.error) {
        message.warning(`重放已记录但请求异常：${run.error}`)
      } else {
        message.success(`重放完成：HTTP ${run.status_code} · ${run.duration_ms} ms`)
      }
      setPage(1)
      await listQuery.refetch()
    } catch (error) {
      message.error(extractErrorMessage(error, '重放失败'))
    }
  }

  const openEvidence = (run: ReplayRun) => {
    if (!run.evidence_ref) {
      return
    }
    window.open(`/api/evidence/${run.evidence_ref}/content`, '_blank', 'noopener,noreferrer')
  }

  const columns: ColumnsType<ReplayRun> = [
    {
      title: '时间', dataIndex: 'created_at', key: 'created_at', width: 160,
      render: (value: string) => <Text style={{ fontSize: 12 }}>{formatDateTime(value)}</Text>,
    },
    {
      title: '方法', dataIndex: 'method', key: 'method', width: 90,
      render: (value: string) => <Text strong style={{ fontSize: 12 }}>{value}</Text>,
    },
    {
      title: '目标', dataIndex: 'url', key: 'url', align: 'left',
      render: (value: string, row) => (
        <div style={{ minWidth: 0 }}>
          <Text style={{ fontSize: 13 }} ellipsis={{ tooltip: value }}>{value}</Text>
          {row.error && (
            <div className="skx-caption-sm" style={{ color: palette.red, marginTop: 2 }}>{row.error}</div>
          )}
        </div>
      ),
    },
    {
      title: '状态', dataIndex: 'status_code', key: 'status_code', width: 90,
      render: (value: number) => (
        <Text style={{ fontSize: 13, color: statusColor(value), fontWeight: 500 }}>
          {value > 0 ? value : '失败'}
        </Text>
      ),
    },
    {
      title: '耗时', dataIndex: 'duration_ms', key: 'duration_ms', width: 90,
      render: (value: number) => <Text style={{ fontSize: 13 }}>{value ? `${value} ms` : '-'}</Text>,
    },
    {
      title: '证据', key: 'evidence', width: 110,
      render: (_, row) => (
        <Button
          type="link"
          size="small"
          icon={<DownloadOutlined />}
          disabled={!row.evidence_ref}
          onClick={() => openEvidence(row)}
        >
          下载
        </Button>
      ),
    },
    {
      title: '操作', key: 'action', width: 90, fixed: 'right',
      render: (_, row) => <Button type="link" size="small" onClick={() => setDetail(row)}>详情</Button>,
    },
  ]

  return (
    <>
      <PageActions>
        <Button icon={<ReloadOutlined />} loading={listQuery.isFetching} onClick={() => listQuery.refetch()}>
          刷新
        </Button>
      </PageActions>

      <Card>
        <div className="skx-list-toolbar">
          <Text strong>发起重放</Text>
          <Tag color="blue">只读方法</Tag>
        </div>

        {activeAuthorizations.length === 0 && !authorizationsQuery.isLoading && (
          <Alert
            type="warning"
            showIcon
            message="暂无有效授权，请先在资产与授权页创建"
            style={{ marginBottom: 16 }}
          />
        )}

        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          <Space wrap>
            <Select
              style={{ width: 340 }}
              placeholder="选择授权记录"
              value={authzID}
              onChange={setAuthzID}
              loading={authorizationsQuery.isLoading}
              options={activeAuthorizations.map((authorization) => ({
                value: authorization.id,
                label: `${authorization.asset_value || authorization.id} · 到期 ${formatDateTime(authorization.not_after)}`,
              }))}
            />
            <Select
              style={{ width: 120 }}
              value={method}
              onChange={setMethod}
              options={REPLAY_METHODS}
            />
          </Space>
          <Input
            placeholder="https://target.example/api/items?id=1"
            value={targetURL}
            onChange={(event) => setTargetURL(event.target.value)}
            onPressEnter={submit}
            allowClear
          />
          <Input.TextArea
            rows={4}
            placeholder={'请求头，每行一个 Key: Value\nAccept: application/json'}
            value={headerText}
            onChange={(event) => setHeaderText(event.target.value)}
            style={{ fontFamily: 'var(--skx-font-mono)' }}
          />
          <Space wrap>
            <Button type="primary" loading={createReplay.isPending} onClick={submit}>
              发送重放
            </Button>
            <Text type="secondary" style={{ fontSize: 12 }}>
              目标必须在授权范围内；响应正文保留上限 256KB；凭据类请求头落库前自动脱敏
            </Text>
          </Space>
        </Space>
      </Card>

      <Card title="重放历史" style={{ marginTop: 16 }}>
        <SkxTable
          dataSource={runs}
          columns={columns}
          rowKey="id"
          loading={listQuery.isFetching && !listQuery.data}
          pagination={{
            current: page,
            pageSize,
            total,
            showSizeChanger: true,
            pageSizeOptions: ['20', '50', '100'],
            showTotal: (count) => `共 ${count} 条`,
            onChange: (nextPage, nextPageSize) => {
              setPage(nextPageSize !== pageSize ? 1 : nextPage)
              setPageSize(nextPageSize)
            },
          }}
          scroll={{ x: 1080 }}
          size="middle"
          bordered
          locale={{ emptyText: '暂无重放记录' }}
        />
      </Card>

      <Drawer
        title="重放详情"
        width={720}
        open={Boolean(detail)}
        onClose={() => setDetail(null)}
        destroyOnClose
      >
        {detail && (
          <>
            <Descriptions bordered column={2} size="small">
              <Descriptions.Item label="方法">{detail.method}</Descriptions.Item>
              <Descriptions.Item label="状态">
                <Text style={{ color: statusColor(detail.status_code), fontWeight: 500 }}>
                  {detail.status_code > 0 ? detail.status_code : '失败'}
                </Text>
              </Descriptions.Item>
              <Descriptions.Item label="URL" span={2}>
                <Text copyable style={{ fontSize: 12 }}>{detail.url}</Text>
              </Descriptions.Item>
              <Descriptions.Item label="授权">{detail.authz_id}</Descriptions.Item>
              <Descriptions.Item label="时间">{formatDateTime(detail.created_at)}</Descriptions.Item>
              <Descriptions.Item label="耗时">{detail.duration_ms} ms</Descriptions.Item>
              <Descriptions.Item label="证据">
                {detail.evidence_ref ? (
                  <Button type="link" size="small" onClick={() => openEvidence(detail)}>
                    下载响应证据
                  </Button>
                ) : '无'}
              </Descriptions.Item>
              {detail.error && (
                <Descriptions.Item label="错误" span={2}>
                  <Text style={{ color: palette.red }}>{detail.error}</Text>
                </Descriptions.Item>
              )}
            </Descriptions>

            <Text strong style={{ display: 'block', margin: '20px 0 8px' }}>请求头（已脱敏）</Text>
            <pre className="skx-pre">{formatHeaders(detail.request_headers)}</pre>

            <Text strong style={{ display: 'block', margin: '20px 0 8px' }}>响应头（已脱敏）</Text>
            <pre className="skx-pre">{formatHeaders(detail.response_headers)}</pre>
          </>
        )}
      </Drawer>
    </>
  )
}

export default Replay
