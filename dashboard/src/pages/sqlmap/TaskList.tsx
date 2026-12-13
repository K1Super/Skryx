/**
 * TaskList - SQLMap 任务列表
 *
 * 调用 GET /api/sqlmap/proxy/admin/list 获取所有任务（管理员视图）
 * 表格列：TaskID / 状态 / 操作（查看详情/Stop/Kill/Delete）
 * 自动 5s 轮询刷新状态
 */

import React, { useState } from 'react'
import {
  Card, Table, Button, Space, Tag, Tooltip, message, Modal, Typography,
} from 'antd'
import {
  ReloadOutlined, EyeOutlined, StopOutlined, DeleteOutlined,
  ThunderboltOutlined, CheckCircleOutlined, ClockCircleOutlined,
} from '@ant-design/icons'
import { useNavigate } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import request from '../../utils/request'
import { palette } from '../../lib/design'

const { Text } = Typography

interface TaskInfo {
  taskid: string
  status: 'running' | 'terminated' | 'not running'
}

const STATUS_TEXT: Record<string, { color: string; text: string }> = {
  'running': { color: palette.accentText, text: '运行中' },
  'terminated': { color: palette.label2, text: '已终止' },
  'not running': { color: palette.orange, text: '未启动' },
}

export default function TaskList() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [autoRefresh, setAutoRefresh] = useState(true)

  const tasksQuery = useQuery({
    queryKey: ['sqlmap-tasks'],
    queryFn: async () => {
      const resp = await request.get('/sqlmap/proxy/admin/list') as any
      const taskMap = resp?.tasks || {}
      const list: TaskInfo[] = Object.entries(taskMap).map(([taskid, status]) => ({
        taskid,
        status: status as TaskInfo['status'],
      }))
      // 按 taskid 降序（最新创建的在前）
      list.sort((a, b) => b.taskid.localeCompare(a.taskid))
      return list
    },
    refetchInterval: autoRefresh ? 5000 : false,
  })

  const tasks = tasksQuery.data ?? []
  const tableLoading = tasksQuery.isLoading

  const refreshTasks = () => queryClient.invalidateQueries({ queryKey: ['sqlmap-tasks'] })

  const stopMutation = useMutation({
    mutationFn: async (taskid: string) => {
      await request.get(`/sqlmap/proxy/scan/${taskid}/stop`)
    },
    onSuccess: async (_, taskid) => {
      message.success(`任务 ${taskid.slice(0, 8)} 已停止`)
      await refreshTasks()
    },
    onError: () => {
      message.error('停止失败')
    },
  })

  const killMutation = useMutation({
    mutationFn: async (taskid: string) => {
      await request.get(`/sqlmap/proxy/scan/${taskid}/kill`)
    },
    onSuccess: async (_, taskid) => {
      message.success(`任务 ${taskid.slice(0, 8)} 已强制终止`)
      await refreshTasks()
    },
    onError: () => {
      message.error('强制终止失败')
    },
  })

  const deleteMutation = useMutation({
    mutationFn: async (taskid: string) => {
      await request.get(`/sqlmap/proxy/task/${taskid}/delete`)
    },
    onSuccess: async (_, taskid) => {
      message.success(`任务 ${taskid.slice(0, 8)} 已删除`)
      await refreshTasks()
    },
    onError: () => {
      message.error('删除失败')
    },
  })

  const handleStop = (taskid: string) => {
    stopMutation.mutate(taskid)
  }

  const handleKill = (taskid: string) => {
    Modal.confirm({
      title: '确认强制终止任务？',
      content: `TaskID: ${taskid}`,
      okText: '强制终止',
      okType: 'danger',
      cancelText: '取消',
      onOk: () => killMutation.mutateAsync(taskid).catch(() => undefined),
    })
  }

  const handleDelete = (taskid: string) => {
    Modal.confirm({
      title: '确认删除任务？',
      content: `TaskID: ${taskid}\n删除后任务数据将不可恢复。`,
      okText: '删除',
      okType: 'danger',
      cancelText: '取消',
      onOk: () => deleteMutation.mutateAsync(taskid).catch(() => undefined),
    })
  }

  const columns = [
    {
      title: 'TaskID',
      dataIndex: 'taskid',
      key: 'taskid',
      width: 200,
      render: (id: string) => (
        <Tooltip title={id}>
          <Text code style={{ fontSize: 12 }}>{id}</Text>
        </Tooltip>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 120,
      render: (status: string) => {
        const info = STATUS_TEXT[status] || { color: palette.label2, text: status }
        return <span className="skx-status" style={{ color: info.color }}>{info.text}</span>
      },
    },
    {
      title: '操作',
      key: 'actions',
      width: 280,
      render: (_: unknown, record: TaskInfo) => (
        <Space size="small">
          <Button
            type="primary"
            size="small"
            icon={<EyeOutlined />}
            onClick={() => navigate(`/sqlmap/tasks/${record.taskid}`)}
          >
            详情
          </Button>
          <Tooltip title="优雅停止">
            <Button
              size="small"
              icon={<StopOutlined />}
              onClick={() => handleStop(record.taskid)}
              disabled={record.status !== 'running'}
            >
              停止
            </Button>
          </Tooltip>
          <Tooltip title="强制终止（Kill）">
            <Button
              size="small"
              danger
              aria-label="强制终止任务"
              icon={<ThunderboltOutlined />}
              onClick={() => handleKill(record.taskid)}
              disabled={record.status !== 'running'}
            />
          </Tooltip>
          <Tooltip title="删除任务">
            <Button
              size="small"
              danger
              aria-label="删除任务"
              icon={<DeleteOutlined />}
              onClick={() => handleDelete(record.taskid)}
            />
          </Tooltip>
        </Space>
      ),
    },
  ]

  return (
    <Card
      title={
        <Space>
          <ThunderboltOutlined style={{ color: 'var(--skx-label-2)' }} />
          <span>SQLMap 任务列表</span>
          <Tag>{tasks.length}</Tag>
        </Space>
      }
      extra={
        <Space>
          <Button
            size="small"
            icon={<ReloadOutlined />}
            onClick={() => tasksQuery.refetch()}
            loading={tasksQuery.isFetching}
          >
            刷新
          </Button>
          <Tooltip title={autoRefresh ? '关闭自动刷新' : '开启自动刷新'}>
            <Button
              size="small"
              type={autoRefresh ? 'primary' : 'default'}
              onClick={() => setAutoRefresh(!autoRefresh)}
            >
              {autoRefresh ? <CheckCircleOutlined /> : <ClockCircleOutlined />}
              {autoRefresh ? ' 自动' : ' 手动'}
            </Button>
          </Tooltip>
        </Space>
      }
    >
      <Table
        columns={columns}
        dataSource={tasks}
        rowKey="taskid"
        loading={tableLoading}
        pagination={{ pageSize: 20, showSizeChanger: true, pageSizeOptions: ['10', '20', '50'] }}
        size="small"
        locale={{ emptyText: '暂无任务，前往"新建任务" Tab 创建' }}
      />
    </Card>
  )
}
