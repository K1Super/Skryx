import React, { useState } from 'react'
import {
  Alert, Button, Card, Descriptions, Empty, Modal, Select, Space, Tag, Typography, message,
} from 'antd'
import { PlusOutlined, ReloadOutlined } from '@ant-design/icons'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import ReactECharts from 'echarts-for-react'
import request, { extractErrorMessage } from '../../utils/request'
import {
  SkxTable, StatusTag, VulnCount, EmptyState, formatDateTime, formatDuration,
} from '../../components/common'
import PageActions from '../../components/PageActions'
import { palette, severityMeta } from '../../lib/design'
import { mapTaskRow, type TaskListResponse, type TaskRow } from './taskUtils'

const { Text } = Typography

const statusOptions = [
  { value: 'active', label: '进行中' },
  { value: 'running', label: '扫描中' },
  { value: 'pending', label: '排队中' },
  { value: 'completed', label: '已完成' },
  { value: 'stopped', label: '已终止' },
  { value: 'failed', label: '扫描失败' },
]

const templateSetLabel = (value: string) => {
  if (value === 'official') return '官方模板库'
  if (value === 'selected') return '模板中心指定'
  if (value === 'custom') return '自定义模板'
  return '-'
}

const severityLabel = (value: string) => {
  const labels: Record<string, string> = {
    critical: '严重',
    high: '高危',
    medium: '中危',
    low: '低危',
    info: '信息',
  }
  return labels[value] || value
}

const ScanTaskList: React.FC = () => {
  const navigate = useNavigate()
  const [searchParams, setSearchParams] = useSearchParams()
  const [page, setPage] = useState(1)
  const statusFilter = searchParams.get('status') || undefined
  const [selectedTask, setSelectedTask] = useState<TaskRow | null>(null)
  const [detailVisible, setDetailVisible] = useState(false)

  const tasksQuery = useQuery({
    queryKey: ['scan-tasks', page, statusFilter],
    queryFn: () => request.get('/scan/tasks', {
      params: { page, page_size: 10, status: statusFilter },
    }) as Promise<TaskListResponse>,
    refetchInterval: 5000,
  })

  const tasks = (tasksQuery.data?.data || []).map(mapTaskRow)
  const total = tasksQuery.data?.total || 0
  const loading = tasksQuery.isFetching && !tasksQuery.data
  const error = tasksQuery.error as Error | null

  const detailQuery = useQuery({
    queryKey: ['scan-results', selectedTask?.id],
    queryFn: () => request.get('/scan/results', {
      params: { task_id: selectedTask!.id },
    }) as Promise<{ data: any[]; total: number }>,
    enabled: Boolean(selectedTask),
  })
  const detailResults = detailQuery.data?.data || []

  const handleStop = (task: TaskRow) => {
    Modal.confirm({
      title: '终止扫描任务',
      content: `确定要终止任务「${task.name}」吗？终止后将停止后续扫描，仅保留已扫描到的漏洞数据。`,
      okText: '确定终止',
      cancelText: '取消',
      okButtonProps: { danger: true },
      centered: true,
      onOk: async () => {
        try {
          await request.post(`/scan/tasks/${task.id}/stop`, {})
          message.success('任务已成功终止')
          await tasksQuery.refetch()
        } catch (err: any) {
          message.error(extractErrorMessage(err, '终止任务失败，请稍后重试'))
        }
      },
    })
  }

  const openDetail = (task: TaskRow) => {
    setSelectedTask(task)
    setDetailVisible(true)
  }

  const severityData = detailResults.reduce((acc: Record<string, number>, vuln: any) => {
    const severity = vuln.severity || 'info'
    acc[severity] = (acc[severity] || 0) + 1
    return acc
  }, {})

  const columns = [
    {
      title: '任务编号', dataIndex: 'taskNo', key: 'taskNo', width: 160,
      render: (value: string) => <Text style={{ fontSize: 13 }}>{value}</Text>,
    },
    {
      title: '任务名称', dataIndex: 'name', key: 'name', width: 180, ellipsis: true,
      render: (value: string) => <Text style={{ fontSize: 13 }}>{value}</Text>,
    },
    {
      title: '扫描目标', dataIndex: 'target', key: 'target', width: 260, ellipsis: true,
      render: (value: string) => (
        <a href={value} target="_blank" rel="noreferrer" style={{ color: 'var(--skx-accent-text)', fontSize: 13 }}>
          {value}
        </a>
      ),
    },
    {
      title: '状态', dataIndex: 'rawStatus', key: 'status', width: 100,
      render: (value: string) => <StatusTag status={value} />,
    },
    {
      title: '进度', dataIndex: 'progress', key: 'progress', width: 170,
      render: (progress: number, row: TaskRow) => (
        <div>
          <Text style={{ fontSize: 13 }}>{progress}%（{row.scannedURLs}/{row.totalURLs}）</Text>
          <span className="skx-table-progress"><i style={{ width: `${progress}%` }} /></span>
        </div>
      ),
    },
    {
      title: '发现漏洞', dataIndex: 'vulnCount', key: 'vulnCount', width: 100,
      render: (count: number, row: TaskRow) => (
        <VulnCount
          count={count}
          maxSeverity={row.maxSeverity}
          onClick={count > 0 ? () => navigate(`/offense/findings?task_id=${row.id}`) : undefined}
        />
      ),
    },
    {
      title: '耗时', key: 'duration', width: 150,
      render: (_: unknown, row: TaskRow) => <Text style={{ fontSize: 13 }}>{formatDuration(row.durationMs)}</Text>,
    },
    {
      title: '开始时间', dataIndex: 'startedAt', key: 'startedAt', width: 170,
      render: (value: string) => <Text style={{ fontSize: 13 }}>{formatDateTime(value)}</Text>,
    },
    {
      title: '操作', key: 'action', width: 220, fixed: 'right' as const,
      render: (_: unknown, row: TaskRow) => (
        <Space size={4} wrap={false}>
          <Button type="link" size="small" onClick={() => openDetail(row)}>
            详情
          </Button>
          <Button
            type="link"
            size="small"
            danger
            disabled={!['pending', 'running'].includes(row.rawStatus)}
            onClick={() => handleStop(row)}
          >
            停止
          </Button>
          <Button type="link" size="small" onClick={() => navigate(`/reports?task_id=${row.id}`)}>
            报告
          </Button>
        </Space>
      ),
    },
  ]

  return (
    <>
      <PageActions>
        <Select
          allowClear
          placeholder="全部状态"
          style={{ width: 130 }}
          value={statusFilter}
          options={statusOptions}
          onChange={(value) => {
            setSearchParams(value ? { status: value } : {})
            setPage(1)
          }}
        />
        <Button icon={<PlusOutlined />} onClick={() => navigate('/offense/campaigns/new')}>
          新建任务
        </Button>
        <Button
          icon={<ReloadOutlined />}
          onClick={() => tasksQuery.refetch()}
          loading={tasksQuery.isFetching}
        >
          刷新
        </Button>
      </PageActions>

      <Card>
        {error && (
          <Alert
            type="error" showIcon
            message="扫描引擎连接失败"
            description={`${error.message}。请确认扫描引擎服务（端口 8082）已启动。`}
            style={{ marginBottom: 16 }}
            action={<Button size="small" onClick={() => tasksQuery.refetch()}>重试</Button>}
          />
        )}

        {!loading && tasks.length === 0 ? (
          <EmptyState
            title="暂无扫描任务"
            description="请前往创建任务页面启动扫描"
            actionText="创建扫描任务"
            onAction={() => navigate('/offense/campaigns/new')}
            simple
          />
        ) : (
          <SkxTable
            dataSource={tasks}
            columns={columns}
            rowKey="id"
            loading={loading}
            pagination={{
              current: page,
              pageSize: 10,
              total,
              showSizeChanger: false,
              showTotal: (count) => `共 ${count} 条`,
              onChange: (nextPage) => setPage(nextPage),
            }}
            scroll={{ x: 1450 }}
            size="middle"
            bordered
          />
        )}
      </Card>

      <Modal
        title="任务详情"
        open={detailVisible}
        onCancel={() => setDetailVisible(false)}
        footer={selectedTask ? (
          <Space>
            <Button onClick={() => setDetailVisible(false)}>关闭</Button>
            <Button onClick={() => navigate(`/offense/findings?task_id=${selectedTask.id}`)}>查看漏洞</Button>
            <Button onClick={() => navigate(`/offense/findings?baseline=${selectedTask.id}`)}>修复对比</Button>
            <Button type="primary" onClick={() => navigate(`/reports?task_id=${selectedTask.id}`)}>导出报告</Button>
          </Space>
        ) : null}
        width={800}
      >
        {selectedTask && (
          <>
            <Descriptions bordered column={2} size="small" style={{ marginBottom: 16 }}>
              <Descriptions.Item label="任务编号">{selectedTask.taskNo}</Descriptions.Item>
              <Descriptions.Item label="任务名称">{selectedTask.name}</Descriptions.Item>
              <Descriptions.Item label="模板来源">{templateSetLabel(selectedTask.templateSet)}</Descriptions.Item>
              <Descriptions.Item label="并发数">{selectedTask.concurrency || '-'}</Descriptions.Item>
              <Descriptions.Item label="最大深度">{selectedTask.maxDepth || '-'}</Descriptions.Item>
              <Descriptions.Item label="超时时间">{selectedTask.timeout ? `${selectedTask.timeout} 秒` : '-'}</Descriptions.Item>
              <Descriptions.Item label="包含路径" span={2}>
                {selectedTask.scope.length > 0 ? selectedTask.scope.join('、') : '全部路径'}
              </Descriptions.Item>
              <Descriptions.Item label="排除路径" span={2}>
                {selectedTask.excludePaths.length > 0 ? selectedTask.excludePaths.join('、') : '无'}
              </Descriptions.Item>
              <Descriptions.Item label="严重级别">
                {selectedTask.severities.length > 0
                  ? selectedTask.severities.map((item) => (
                    <Tag key={item} bordered style={{ marginInlineEnd: 4 }}>{severityLabel(item)}</Tag>
                  ))
                  : '-'}
              </Descriptions.Item>
              <Descriptions.Item label="标签" span={2}>
                {selectedTask.tags.length > 0
                  ? (
                    <Space size={4} wrap>
                      {selectedTask.tags.map((item) => (
                        <Tag key={item} bordered style={{ marginInlineEnd: 0 }}>{item}</Tag>
                      ))}
                    </Space>
                  )
                  : '-'}
              </Descriptions.Item>
              <Descriptions.Item label="指定模板" span={2}>
                {selectedTask.templateKeys.length > 0 ? (
                  <Space size={4} wrap>
                    {selectedTask.templateKeys.slice(0, 6).map((key) => (
                      <Tag key={key} bordered style={{ marginInlineEnd: 0 }}>{key}</Tag>
                    ))}
                    {selectedTask.templateKeys.length > 6 && (
                      <Text type="secondary">等 {selectedTask.templateKeys.length} 个</Text>
                    )}
                  </Space>
                ) : '-'}
              </Descriptions.Item>
              <Descriptions.Item label="目标地址" span={2}>
                <Text copyable>{selectedTask.target}</Text>
              </Descriptions.Item>
              <Descriptions.Item label="状态">
                <StatusTag status={selectedTask.rawStatus} />
              </Descriptions.Item>
              <Descriptions.Item label="耗时">{formatDuration(selectedTask.durationMs)}</Descriptions.Item>
              <Descriptions.Item label="开始时间">{formatDateTime(selectedTask.startedAt)}</Descriptions.Item>
              <Descriptions.Item label="结束时间">{formatDateTime(selectedTask.completedAt)}</Descriptions.Item>
              <Descriptions.Item label="已扫描URL">
                {selectedTask.scannedURLs} / {selectedTask.totalURLs}
              </Descriptions.Item>
              <Descriptions.Item label="发现漏洞">
                <VulnCount count={selectedTask.vulnCount} maxSeverity={selectedTask.maxSeverity} />
              </Descriptions.Item>
            </Descriptions>

            <div className="skx-section-title" style={{ marginBottom: 8 }}>漏洞严重程度分布</div>
            {detailQuery.error ? (
              <Alert type="error" showIcon message="该任务结果加载失败" />
            ) : detailResults.length > 0 ? (
              <ReactECharts
                option={{
                  color: [palette.red, palette.orange, palette.amber, palette.label2],
                  tooltip: {
                    trigger: 'item',
                    backgroundColor: palette.white,
                    borderColor: palette.separator,
                    borderWidth: 1,
                    textStyle: { color: palette.label, fontSize: 12 },
                  },
                  series: [{
                    type: 'pie',
                    radius: ['34%', '62%'],
                    itemStyle: { borderColor: palette.white, borderWidth: 2 },
                    label: { color: palette.label2, fontSize: 11 },
                    data: [
                      { value: severityData.critical || 0, name: '严重', itemStyle: { color: severityMeta.critical.color } },
                      { value: severityData.high || 0, name: '高危', itemStyle: { color: severityMeta.high.color } },
                      { value: severityData.medium || 0, name: '中危', itemStyle: { color: severityMeta.medium.color } },
                      { value: severityData.low || 0, name: '低危', itemStyle: { color: severityMeta.low.color } },
                      { value: severityData.info || 0, name: '信息', itemStyle: { color: severityMeta.info.color } },
                    ],
                  }],
                }}
                style={{ height: 300 }}
              />
            ) : (
              <Empty description="该任务暂无漏洞数据" image={Empty.PRESENTED_IMAGE_SIMPLE} />
            )}
          </>
        )}
      </Modal>
    </>
  )
}

export default ScanTaskList
