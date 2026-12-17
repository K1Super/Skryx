import React, { useState } from 'react'
import {
  Alert, Button, Card, Descriptions, Drawer, Empty, Input, Modal, Select, Space, Switch, Typography, message,
} from 'antd'
import { ReloadOutlined } from '@ant-design/icons'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import request, { extractErrorMessage } from '../../utils/request'
import { SkxTable, formatDateTime } from '../../components/common'
import PageActions from '../../components/PageActions'
import { palette } from '../../lib/design'
import {
  useProxyFlows, useProxyFlowDetail, useProxyStatus, type ProxyFlowItem,
} from '../../hooks/proxyQueries'

const { Text } = Typography

const methodOptions = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'CONNECT'].map((value) => ({
  value,
  label: value,
}))

const sensitiveHeaderPattern = /(authorization|cookie|token|api[-_]?key|secret)/i

// 只读方法才能进入重放工作台；敏感头不预填，避免把捕获到的凭据带进表单。
const replayableMethods = new Set(['GET', 'HEAD', 'OPTIONS'])

function replaySafeHeaders(headers?: Record<string, string>): Record<string, string> {
  const safe: Record<string, string> = {}
  for (const [key, value] of Object.entries(headers || {})) {
    if (!sensitiveHeaderPattern.test(key)) {
      safe[key] = value
    }
  }
  return safe
}

function formatBytes(value: number): string {
  if (!value || value < 0) {
    return '-'
  }
  const units = ['B', 'KB', 'MB', 'GB']
  let size = value
  let index = 0
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024
    index += 1
  }
  return `${size.toFixed(index === 0 ? 0 : 1)} ${units[index]}`
}

function statusColor(code: number): string {
  if (code >= 500) return palette.red
  if (code >= 400) return palette.orange
  if (code >= 300) return palette.accentText
  if (code >= 200) return palette.green
  return palette.label2
}

/** 被动代理：展示捕获流量并支持一键投递扫描。 */
const ProxyPanel: React.FC = () => {
  const navigate = useNavigate()
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [host, setHost] = useState<string | undefined>(undefined)
  const [method, setMethod] = useState<string | undefined>(undefined)
  const [search, setSearch] = useState('')
  const [detailID, setDetailID] = useState<string | undefined>(undefined)
  const [showSensitive, setShowSensitive] = useState(false)
  const [pendingFlow, setPendingFlow] = useState<ProxyFlowItem | null>(null)
  const [authzID, setAuthzID] = useState<string | undefined>(undefined)
  const [scanPending, setScanPending] = useState(false)

  const statusQuery = useProxyStatus()
  const flowQuery = useProxyFlows({ host, method, search, page, pageSize })
  const detailQuery = useProxyFlowDetail(detailID)
  const authorizationsQuery = useQuery({
    queryKey: ['authorizations', 'active'],
    queryFn: () => request.get('/authorizations', {
      params: { status: 'active', page: 1, pageSize: 200 },
    }) as Promise<{ data: Array<{ id: string; asset_value?: string; not_after: string }> }>,
  })
  const activeAuthorizations = authorizationsQuery.data?.data || []

  const status = statusQuery.data
  const flows = flowQuery.data?.data || []
  const total = flowQuery.data?.total || 0
  const hosts = flowQuery.data?.hosts || []
  const detail = detailQuery.data?.data
  const error = flowQuery.error as Error | null

  const openDetail = (flow: ProxyFlowItem) => {
    setShowSensitive(false)
    setDetailID(flow.id)
  }

  const scanFlow = (flow: ProxyFlowItem) => {
    setAuthzID(undefined)
    setPendingFlow(flow)
  }

  const replayFlow = (flow: ProxyFlowItem) => {
    navigate('/offense/replay', {
      state: { url: flow.url, method: flow.method, headers: replaySafeHeaders(flow.req_headers) },
    })
  }

  const submitProxyScan = async () => {
    if (!pendingFlow) {
      return
    }
    if (!authzID) {
      message.warning('请选择授权记录')
      return
    }
    setScanPending(true)
    try {
      const resp = await request.post(`/proxy/flows/${pendingFlow.id}/scan`, { authzId: authzID }) as { taskId?: string }
      message.success(`扫描任务已创建${resp?.taskId ? `：${resp.taskId}` : ''}`)
      setPendingFlow(null)
      navigate('/offense/campaigns?status=active')
    } catch (err: any) {
      message.error(extractErrorMessage(err, '投递扫描失败'))
    } finally {
      setScanPending(false)
    }
  }

  const downloadCA = async () => {
    try {
      const response = await fetch('/api/proxy/ca')
      if (!response.ok) {
        const payload = await response.json().catch(() => null)
        throw new Error(extractErrorMessage(payload, 'CA 证书尚未生成'))
      }
      const blob = await response.blob()
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = 'skryx-mitm-ca.crt'
      document.body.appendChild(anchor)
      anchor.click()
      anchor.remove()
      URL.revokeObjectURL(url)
    } catch (err: any) {
      message.error(err?.message || '下载 CA 失败')
    }
  }

  const clearFlows = () => {
    Modal.confirm({
      title: '清空代理流量',
      content: '将删除全部已捕获的请求与响应记录，且无法恢复',
      okText: '清空',
      cancelText: '取消',
      okButtonProps: { danger: true },
      centered: true,
      onOk: async () => {
        try {
          const resp = await request.delete('/proxy/flows') as { deleted?: number }
          message.success(`已清空 ${resp?.deleted ?? 0} 条流量记录`)
          setPage(1)
          await flowQuery.refetch()
        } catch (err: any) {
          message.error(extractErrorMessage(err, '清空失败'))
          throw err
        }
      },
    })
  }

  const renderHeaders = (headers?: Record<string, string>) => {
    const entries = Object.entries(headers || {}).sort(([left], [right]) => left.localeCompare(right))
    if (entries.length === 0) {
      return '无'
    }
    return entries
      .map(([key, value]) => `${key}: ${!showSensitive && sensitiveHeaderPattern.test(key) ? '••••••' : value}`)
      .join('\n')
  }

  const columns = [
    {
      title: '时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 160,
      render: (value: string) => <Text style={{ fontSize: 12 }}>{formatDateTime(value)}</Text>,
    },
    {
      title: '方法',
      dataIndex: 'method',
      key: 'method',
      width: 90,
      render: (value: string) => <Text strong style={{ fontSize: 12 }}>{value}</Text>,
    },
    {
      title: '主机',
      dataIndex: 'host',
      key: 'host',
      width: 170,
      ellipsis: true,
      render: (value: string) => <Text style={{ fontSize: 13 }}>{value || '-'}</Text>,
    },
    {
      title: '路径',
      dataIndex: 'path',
      key: 'path',
      width: 300,
      align: 'left' as const,
      ellipsis: true,
      render: (value: string, flow: ProxyFlowItem) => (
        <span title={flow.url} style={{ fontSize: 13 }}>{value || '/'}</span>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status_code',
      key: 'status_code',
      width: 80,
      render: (value: number) => (
        <Text style={{ fontSize: 13, color: statusColor(value), fontWeight: 500 }}>{value || '-'}</Text>
      ),
    },
    {
      title: '类型',
      dataIndex: 'content_type',
      key: 'content_type',
      width: 150,
      ellipsis: true,
      render: (value: string) => <Text type="secondary" style={{ fontSize: 12 }}>{value || '-'}</Text>,
    },
    {
      title: '大小',
      dataIndex: 'response_size',
      key: 'response_size',
      width: 100,
      render: (value: number) => <Text style={{ fontSize: 13 }}>{formatBytes(value)}</Text>,
    },
    {
      title: '耗时',
      dataIndex: 'duration_ms',
      key: 'duration_ms',
      width: 90,
      render: (value: number) => <Text style={{ fontSize: 13 }}>{value ? `${value} ms` : '-'}</Text>,
    },
    {
      title: '操作',
      key: 'action',
      width: 210,
      fixed: 'right' as const,
      render: (_: unknown, flow: ProxyFlowItem) => (
        <Space size={4}>
          <Button type="link" size="small" onClick={() => openDetail(flow)}>详情</Button>
          <Button type="link" size="small" onClick={() => scanFlow(flow)}>投递扫描</Button>
          <Button
            type="link"
            size="small"
            disabled={!replayableMethods.has(flow.method)}
            title={replayableMethods.has(flow.method) ? undefined : '仅 GET/HEAD/OPTIONS 支持重放'}
            onClick={() => replayFlow(flow)}
          >
            重放
          </Button>
        </Space>
      ),
    },
  ]

  return (
    <>
      <PageActions>
        <Button icon={<ReloadOutlined />} loading={flowQuery.isFetching} onClick={() => flowQuery.refetch()}>
          刷新
        </Button>
        <Button danger disabled={total === 0} onClick={clearFlows}>清空</Button>
      </PageActions>

      <Card>
        {error && (
          <Alert
            type="error"
            showIcon
            message="代理接口连接失败"
            description={`${error.message}。请确认扫描引擎服务（端口 8082）已启动。`}
            style={{ marginBottom: 16 }}
          />
        )}

        <div className="skx-metrics">
          <div className="skx-metric">
            <div className="skx-metric-label">流量记录</div>
            <div className="skx-metric-value">{total}</div>
          </div>
          <div className="skx-metric">
            <div className="skx-metric-label">主机数</div>
            <div className="skx-metric-value">{hosts.length}</div>
          </div>
          <div className="skx-metric">
            <div className="skx-metric-label">监听端口</div>
            <div className="skx-metric-value">{status?.listen_port ?? 8083}</div>
          </div>
          <div className="skx-metric">
            <div className="skx-metric-label">HTTPS MITM</div>
            <div
              className="skx-metric-value"
              style={{ fontSize: 15, lineHeight: '32px', color: status?.mitm_enabled ? palette.green : palette.label2 }}
            >
              {status?.mitm_enabled ? 'CA 已配置' : '仅隧道'}
            </div>
          </div>
        </div>

        <Space wrap style={{ marginBottom: 16 }}>
          <Input.Search
            allowClear
            placeholder="搜索 URL"
            style={{ width: 260 }}
            onSearch={(value) => {
              setSearch(value.trim())
              setPage(1)
            }}
          />
          <Select
            allowClear
            placeholder="全部主机"
            style={{ width: 190 }}
            value={host}
            options={hosts.map((item) => ({ value: item, label: item }))}
            onChange={(value) => {
              setHost(value)
              setPage(1)
            }}
          />
          <Select
            allowClear
            placeholder="全部方法"
            style={{ width: 140 }}
            value={method}
            options={methodOptions}
            onChange={(value) => {
              setMethod(value)
              setPage(1)
            }}
          />
        </Space>

        {flows.length === 0 && !flowQuery.isFetching ? (
          <Empty description="暂无代理流量，配置浏览器代理后浏览目标站点即可捕获" />
        ) : (
          <SkxTable
            dataSource={flows}
            columns={columns}
            rowKey="id"
            loading={flowQuery.isFetching && !flowQuery.data}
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
            scroll={{ x: 1360 }}
            size="middle"
            bordered
          />
        )}
      </Card>

      <Card title="代理接入" size="small" style={{ marginTop: 16 }}>
        <Space direction="vertical" size={6}>
          <Text>1. 将浏览器或系统代理指向 <Text code>127.0.0.1:{status?.listen_port ?? 8083}</Text></Text>
          <Text>2. HTTP 流量自动记录；HTTPS 在未启用 MITM 时仅记录 CONNECT 隧道条目</Text>
          <Text type="secondary">
            3. 将 CA 证书与私钥放入 <Text code>{status?.ca_cert || './certs/ca.crt'}</Text> 与 <Text code>./certs/ca.key</Text> 并重启扫描引擎后启用 MITM，同时需将 CA 安装到浏览器信任根
          </Text>
          <Button size="small" onClick={downloadCA}>下载 CA 证书</Button>
          <Text type="secondary">4. 仅保留最近 {status?.retention ?? 2000} 条流量，代理仅用于已授权测试</Text>
        </Space>
      </Card>

      <Drawer
        title="流量详情"
        width={720}
        open={Boolean(detailID)}
        onClose={() => setDetailID(undefined)}
        destroyOnClose
      >
        {detailQuery.isLoading ? (
          <Text type="secondary">加载中</Text>
        ) : detail ? (
          <>
            <Descriptions bordered column={2} size="small">
              <Descriptions.Item label="方法">{detail.method}</Descriptions.Item>
              <Descriptions.Item label="状态">
                <Text style={{ color: statusColor(detail.status_code), fontWeight: 500 }}>{detail.status_code}</Text>
              </Descriptions.Item>
              <Descriptions.Item label="URL" span={2}>
                <Text copyable style={{ fontSize: 12 }}>{detail.url}</Text>
              </Descriptions.Item>
              <Descriptions.Item label="主机">{detail.host || '-'}</Descriptions.Item>
              <Descriptions.Item label="时间">{formatDateTime(detail.created_at)}</Descriptions.Item>
              <Descriptions.Item label="耗时">{detail.duration_ms} ms</Descriptions.Item>
              <Descriptions.Item label="响应大小">{formatBytes(detail.response_size)}</Descriptions.Item>
              <Descriptions.Item label="内容类型" span={2}>{detail.content_type || '-'}</Descriptions.Item>
            </Descriptions>

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', margin: '20px 0 8px' }}>
              <Text strong>请求头</Text>
              <Space size={8}>
                <Text type="secondary" style={{ fontSize: 12 }}>显示敏感头</Text>
                <Switch size="small" checked={showSensitive} onChange={setShowSensitive} />
              </Space>
            </div>
            <pre className="skx-pre">{renderHeaders(detail.req_headers)}</pre>

            <Text strong>请求正文</Text>
            <pre className="skx-pre">{detail.req_body || '无正文或未捕获'}</pre>

            <Text strong>响应头</Text>
            <pre className="skx-pre">{renderHeaders(detail.resp_headers)}</pre>

            <Text strong>响应正文</Text>
            <pre className="skx-pre">{detail.resp_body || '无正文、二进制内容或未捕获'}</pre>
            <Text type="secondary" style={{ fontSize: 12 }}>响应正文预览最多保留 64KB，请求正文最多 16KB，敏感头默认脱敏显示</Text>

            <div style={{ marginTop: 16 }}>
              <Space>
                <Button type="primary" onClick={() => scanFlow(detail)}>投递扫描</Button>
                <Button
                  disabled={!replayableMethods.has(detail.method)}
                  onClick={() => replayFlow(detail)}
                >
                  重放请求
                </Button>
              </Space>
            </div>
          </>
        ) : (
          <Text type="secondary">记录不存在或已清理</Text>
        )}
      </Drawer>

      <Modal
        open={pendingFlow !== null}
        title="投递扫描"
        okText="创建扫描"
        cancelText="取消"
        centered
        confirmLoading={scanPending}
        onOk={submitProxyScan}
        onCancel={() => setPendingFlow(null)}
      >
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          <Text>{pendingFlow?.method} {pendingFlow?.url}</Text>
          {activeAuthorizations.length === 0 && (
            <Text type="danger">暂无有效授权，请先在资产与授权页创建</Text>
          )}
          <Select
            style={{ width: '100%' }}
            value={authzID}
            onChange={setAuthzID}
            disabled={activeAuthorizations.length === 0}
            options={activeAuthorizations.map((authorization) => ({
              value: authorization.id,
              label: `${authorization.asset_value || authorization.id} · 到期 ${formatDateTime(authorization.not_after)}`,
            }))}
          />
        </Space>
      </Modal>
    </>
  )
}

export default ProxyPanel
