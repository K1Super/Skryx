import React, { useState } from 'react'
import {
  Alert, Button, Card, Descriptions, Drawer, Empty, Modal, Space, Spin, Typography, message,
} from 'antd'
import {
  DeleteOutlined, EyeOutlined, FilePdfOutlined, FileTextOutlined, PlusOutlined, ReloadOutlined,
} from '@ant-design/icons'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import request, { extractErrorMessage } from '../../utils/request'
import { useTaskSelection } from '../../hooks/useTaskSelection'
import TaskSelector from '../../components/TaskSelector'
import {
  useReportDetail, useReportList, reportMaxSeverity,
  type ReportDetail, type ReportMeta, type ReportVulnerability,
} from '../../hooks/reportQueries'
import {
  SkxTable, SeverityTag, VulnCount, EmptyState, formatDateTime,
} from '../../components/common'
import PageActions from '../../components/PageActions'
import { palette, severityMeta } from '../../lib/design'

const { Text } = Typography

function riskColor(score: number): string {
  if (score >= 8) return palette.red
  if (score >= 6) return palette.orange
  if (score > 0) return palette.green
  return palette.label2
}

const Reports: React.FC = () => {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [taskId, setTaskId] = useTaskSelection()
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(10)
  const [detailID, setDetailID] = useState<string | undefined>(undefined)
  const [downloading, setDownloading] = useState('')

  const reportList = useReportList({ page, pageSize })
  const detailQuery = useReportDetail(detailID)
  const reports = reportList.data?.data || []
  const total = reportList.data?.total || 0
  const listError = reportList.error as Error | null
  const detail: ReportDetail | undefined = detailQuery.data?.data

  const generate = useMutation({
    mutationFn: (targetTaskID: string) => request.post('/reports', { task_id: targetTaskID }) as Promise<{ data: ReportMeta }>,
    onSuccess: (resp) => {
      message.success('报告已生成并保存')
      setDetailID(resp.data.id)
      queryClient.invalidateQueries({ queryKey: ['reports'] })
    },
    onError: (err: any) => {
      message.error(extractErrorMessage(err, '生成报告失败'))
    },
  })

  const downloadReport = async (reportID: string, format: 'html' | 'pdf') => {
    setDownloading(`${reportID}-${format}`)
    try {
      const response = await fetch(`/api/reports/${reportID}/${format}`)
      if (!response.ok) {
        const payload = await response.json().catch(() => null)
        throw new Error(extractErrorMessage(payload, `导出失败（${response.status}）`))
      }
      const blob = await response.blob()
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = `skryx-report-${reportID.slice(0, 8)}.${format}`
      document.body.appendChild(anchor)
      anchor.click()
      anchor.remove()
      URL.revokeObjectURL(url)
    } catch (err: any) {
      message.error(err?.message || '导出失败')
    } finally {
      setDownloading('')
    }
  }

  const handleDelete = (report: ReportMeta) => {
    Modal.confirm({
      title: '删除报告',
      content: `确定删除报告「${report.title}」吗？删除后无法恢复`,
      okText: '删除',
      cancelText: '取消',
      okButtonProps: { danger: true },
      centered: true,
      onOk: async () => {
        try {
          await request.delete(`/reports/${report.id}`)
          message.success('报告已删除')
          if (detailID === report.id) {
            setDetailID(undefined)
          }
          if (reports.length === 1 && page > 1) {
            setPage(page - 1)
          }
          queryClient.invalidateQueries({ queryKey: ['reports'] })
        } catch (err: any) {
          message.error(extractErrorMessage(err, '删除报告失败'))
          throw err
        }
      },
    })
  }

  const columns = [
    {
      title: '报告名称',
      dataIndex: 'title',
      key: 'title',
      width: 260,
      align: 'left' as const,
      render: (value: string, row: ReportMeta) => (
        <div style={{ lineHeight: 1.45, textAlign: 'left' }}>
          <a
            onClick={() => setDetailID(row.id)}
            style={{ color: 'var(--skx-label)', fontWeight: 500, fontSize: 13, cursor: 'pointer' }}
          >
            {value}
          </a>
          <div style={{ color: 'var(--skx-label-2)', fontSize: 12 }}>{row.id.slice(0, 8)}</div>
        </div>
      ),
    },
    {
      title: '任务',
      dataIndex: 'task_name',
      key: 'task_name',
      width: 180,
      ellipsis: true,
      render: (value: string) => <Text style={{ fontSize: 13 }}>{value || '-'}</Text>,
    },
    {
      title: '扫描目标',
      dataIndex: 'target',
      key: 'target',
      width: 260,
      ellipsis: true,
      render: (value: string) => <Text style={{ fontSize: 13 }}>{value || '-'}</Text>,
    },
    {
      title: '漏洞',
      key: 'vulns',
      width: 100,
      render: (_: unknown, row: ReportMeta) => (
        <VulnCount count={row.summary.total_count} maxSeverity={reportMaxSeverity(row.summary)} />
      ),
    },
    {
      title: '风险评分',
      key: 'risk',
      width: 100,
      render: (_: unknown, row: ReportMeta) => (
        <Text strong style={{ color: riskColor(row.summary.risk_score) }}>
          {row.summary.risk_score.toFixed(2)}
        </Text>
      ),
    },
    {
      title: '生成时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 170,
      render: (value: string) => <Text style={{ fontSize: 12 }}>{formatDateTime(value)}</Text>,
    },
    {
      title: '操作',
      key: 'action',
      width: 270,
      fixed: 'right' as const,
      render: (_: unknown, row: ReportMeta) => (
        <Space size={4}>
          <Button type="link" size="small" icon={<EyeOutlined />} onClick={() => setDetailID(row.id)}>
            预览
          </Button>
          <Button
            type="link" size="small" icon={<FileTextOutlined />}
            loading={downloading === `${row.id}-html`}
            onClick={() => downloadReport(row.id, 'html')}
          >
            HTML
          </Button>
          <Button
            type="link" size="small" icon={<FilePdfOutlined />}
            loading={downloading === `${row.id}-pdf`}
            onClick={() => downloadReport(row.id, 'pdf')}
          >
            PDF
          </Button>
          <Button type="link" size="small" danger icon={<DeleteOutlined />} onClick={() => handleDelete(row)}>
            删除
          </Button>
        </Space>
      ),
    },
  ]

  const vulnerabilityColumns = [
    {
      title: '漏洞类型', dataIndex: 'type', key: 'type', width: 200, align: 'left' as const,
      render: (value: string) => <Text style={{ fontSize: 13 }}>{value}</Text>,
    },
    {
      title: '严重性', dataIndex: 'severity', key: 'severity', width: 90,
      render: (value: string) => <SeverityTag severity={value} />,
    },
    {
      title: 'URL', dataIndex: 'url', key: 'url', ellipsis: true, align: 'left' as const,
      render: (value: string) => <Text style={{ fontSize: 12 }}>{value}</Text>,
    },
    {
      title: '方法', dataIndex: 'method', key: 'method', width: 80,
      render: (value: string) => <Text style={{ fontSize: 12 }}>{value || 'GET'}</Text>,
    },
    {
      title: 'CWE', dataIndex: 'cwe', key: 'cwe', width: 90,
      render: (value: string) => <Text style={{ fontSize: 12 }}>{value || '-'}</Text>,
    },
    {
      title: 'CVSS', dataIndex: 'cvss', key: 'cvss', width: 70,
      render: (value: number) => <Text style={{ fontSize: 12 }}>{value ? value.toFixed(1) : '-'}</Text>,
    },
  ]

  const renderVulnDetail = (vuln: ReportVulnerability) => (
    <div style={{ display: 'grid', gap: 10 }}>
      <div>
        <Text strong>描述</Text>
        <pre className="skx-pre">{vuln.description || '无'}</pre>
      </div>
      <div>
        <Text strong>证据</Text>
        <pre className="skx-pre">{vuln.evidence || '无'}</pre>
      </div>
      <div>
        <Text strong>修复建议</Text>
        <pre className="skx-pre">{vuln.solution || '无'}</pre>
      </div>
      {vuln.reference && vuln.reference.length > 0 && (
        <div>
          <Text strong>参考</Text>
          <pre className="skx-pre">{vuln.reference.join('\n')}</pre>
        </div>
      )}
    </div>
  )

  const summaryMetrics = (snapshot: ReportDetail) => (
    <div className="skx-metrics">
      <div className="skx-metric">
        <div className="skx-metric-label">漏洞总数</div>
        <div className="skx-metric-value">{snapshot.summary.total_count}</div>
      </div>
      <div className="skx-metric">
        <div className="skx-metric-label">严重</div>
        <div className="skx-metric-value" style={{ color: severityMeta.critical.color }}>{snapshot.summary.critical_count}</div>
      </div>
      <div className="skx-metric">
        <div className="skx-metric-label">高危</div>
        <div className="skx-metric-value" style={{ color: severityMeta.high.color }}>{snapshot.summary.high_count}</div>
      </div>
      <div className="skx-metric">
        <div className="skx-metric-label">中危</div>
        <div className="skx-metric-value" style={{ color: severityMeta.medium.color }}>{snapshot.summary.medium_count}</div>
      </div>
      <div className="skx-metric">
        <div className="skx-metric-label">低危</div>
        <div className="skx-metric-value" style={{ color: severityMeta.low.color }}>{snapshot.summary.low_count}</div>
      </div>
      <div className="skx-metric">
        <div className="skx-metric-label">风险评分</div>
        <div className="skx-metric-value" style={{ color: riskColor(snapshot.summary.risk_score) }}>
          {snapshot.summary.risk_score.toFixed(2)}
        </div>
      </div>
    </div>
  )

  return (
    <>
      <PageActions>
        <TaskSelector value={taskId} onChange={setTaskId} />
        <Button
          type="primary"
          icon={<PlusOutlined />}
          disabled={!taskId}
          loading={generate.isPending}
          onClick={() => taskId && generate.mutate(taskId)}
        >
          生成报告
        </Button>
        <Button
          icon={<ReloadOutlined />}
          loading={reportList.isFetching}
          onClick={() => reportList.refetch()}
        >
          刷新
        </Button>
      </PageActions>

      <Card>
        {listError && (
          <Alert
            type="error"
            showIcon
            message="报告服务连接失败"
            description={`${listError.message}。请确认扫描引擎服务（端口 8082）已启动。`}
            style={{ marginBottom: 16 }}
          />
        )}

        {!taskId && (
          <Alert
            type="info"
            showIcon
            message="先选择扫描任务，再生成报告"
            description="报告会保存任务与漏洞快照，可在历史列表中预览并导出 HTML 或 PDF"
            style={{ marginBottom: 16 }}
          />
        )}

        {reports.length === 0 && !reportList.isFetching ? (
          <EmptyState
            title="暂无历史报告"
            description="选择一个扫描任务后点击“生成报告”"
            actionText={taskId ? '生成报告' : '创建扫描任务'}
            onAction={() => (taskId ? generate.mutate(taskId) : navigate('/offense/campaigns/new'))}
            simple
          />
        ) : (
          <SkxTable
            dataSource={reports}
            columns={columns}
            rowKey="id"
            loading={reportList.isFetching && !reportList.data}
            pagination={{
              current: page,
              pageSize,
              total,
              showSizeChanger: true,
              pageSizeOptions: ['10', '20', '50'],
              showTotal: (count) => `共 ${count} 份报告`,
              onChange: (nextPage, nextPageSize) => {
                setPage(nextPageSize !== pageSize ? 1 : nextPage)
                setPageSize(nextPageSize)
              },
            }}
            scroll={{ x: 1280 }}
            size="middle"
            bordered
          />
        )}
      </Card>

      <Drawer
        title={detail ? detail.title : '报告预览'}
        width={960}
        open={Boolean(detailID)}
        onClose={() => setDetailID(undefined)}
        destroyOnClose
        footer={detail ? (
          <Space style={{ display: 'flex', justifyContent: 'flex-end' }}>
            <Button
              icon={<FileTextOutlined />}
              loading={downloading === `${detail.id}-html`}
              onClick={() => downloadReport(detail.id, 'html')}
            >
              下载 HTML
            </Button>
            <Button
              type="primary" icon={<FilePdfOutlined />}
              loading={downloading === `${detail.id}-pdf`}
              onClick={() => downloadReport(detail.id, 'pdf')}
            >
              下载 PDF
            </Button>
          </Space>
        ) : null}
      >
        {detailQuery.isLoading ? (
          <div style={{ textAlign: 'center', padding: 60 }}><Spin size="large" /></div>
        ) : detail ? (
          <>
            <Descriptions bordered column={2} size="small" style={{ marginBottom: 16 }}>
              <Descriptions.Item label="报告名称" span={2}>{detail.title}</Descriptions.Item>
              <Descriptions.Item label="任务名称">{detail.task_name || '-'}</Descriptions.Item>
              <Descriptions.Item label="任务状态">{detail.task_status || '-'}</Descriptions.Item>
              <Descriptions.Item label="扫描目标" span={2}>
                <Text copyable style={{ fontSize: 12 }}>{detail.target || '-'}</Text>
              </Descriptions.Item>
              <Descriptions.Item label="开始时间">{formatDateTime(detail.task_started_at)}</Descriptions.Item>
              <Descriptions.Item label="完成时间">{formatDateTime(detail.task_completed_at)}</Descriptions.Item>
              <Descriptions.Item label="生成时间">{formatDateTime(detail.generated_at)}</Descriptions.Item>
              <Descriptions.Item label="扫描 URL">
                {detail.statistics.total_scanned_urls} / {detail.statistics.total_urls}
              </Descriptions.Item>
              <Descriptions.Item label="扫描耗时">{detail.statistics.scan_duration || '-'}</Descriptions.Item>
              <Descriptions.Item label="漏洞密度">{(detail.statistics.vuln_density ?? 0).toFixed(2)} 个/URL</Descriptions.Item>
              <Descriptions.Item label="误报率">{(detail.statistics.false_positive_rate ?? 0).toFixed(2)}%</Descriptions.Item>
            </Descriptions>

            {summaryMetrics(detail)}

            <div className="skx-section-title" style={{ margin: '8px 0 12px' }}>
              漏洞明细（{detail.vulnerabilities.length}）
            </div>
            {detail.vulnerabilities.length === 0 ? (
              <Empty description="本次扫描未发现漏洞" image={Empty.PRESENTED_IMAGE_SIMPLE} />
            ) : (
              <SkxTable
                dataSource={detail.vulnerabilities}
                columns={vulnerabilityColumns}
                rowKey="id"
                pagination={{ pageSize: 10, showSizeChanger: false }}
                size="small"
                bordered
                expandable={{ expandedRowRender: renderVulnDetail }}
              />
            )}
          </>
        ) : (
          <Empty description="报告不存在或已被清理" />
        )}
      </Drawer>
    </>
  )
}

export default Reports
