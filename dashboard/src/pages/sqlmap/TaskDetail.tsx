/**
 * TaskDetail - 任务详情
 *
 * 路由：/sqlmap/tasks/:taskId
 *
 * 5 个子 Tab：
 *   1. 日志    - LiveLogViewer（流式实时日志）
 *   2. 数据    - ResultsViewer（结构化注入结果）
 *   3. 枚举    - EnumerationPanel（DB→Table→Column→Dump 树形）
 *   4. 文件系统  - FilesystemPanel（FILE_READ/FILE_WRITE）
 *   5. OS 接管  - OSTakeoverPanel（os-shell/os-pwn/priv-esc）
 *   6. 错误    - 错误信息列表
 */

import React from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  Card, Tabs, Button, Space, Tag, Tooltip, message, Typography,
  Skeleton, Result, Empty, List,
} from 'antd'
import {
  ArrowLeftOutlined, ReloadOutlined, FileTextOutlined,
  DatabaseOutlined, FolderOpenOutlined, DesktopOutlined,
  BugOutlined, AlertOutlined, InfoCircleOutlined,
} from '@ant-design/icons'
import LiveLogViewer from './components/LiveLogViewer'
import InjectionCard from './components/InjectionCard'
import EnumerationPanel from './EnumerationPanel'
import FilesystemPanel from './FilesystemPanel'
import OSTakeoverPanel from './OSTakeoverPanel'
import request from '../../utils/request'
import { palette } from '../../lib/design'

const { Title, Paragraph, Text } = Typography

interface ScanStatus {
  success: boolean
  status: 'running' | 'terminated' | 'not running'
  returncode: number
}

interface ScanDataItem {
  status: number
  type: number
  type_name: string
  value: unknown
}

interface ScanData {
  success: boolean
  data?: ScanDataItem[]
  error?: string[]
}

// content_type 数字 → 名称（取自 sqlmap lib/core/enums.py CONTENT_TYPE）
const CONTENT_TYPE_NAMES: Record<number, string> = {
  1: 'SESSION',
  2: 'DBMS_FINGERPRINT',
  3: 'BANNER',
  4: 'CURRENT_USER',
  5: 'CURRENT_DB',
  6: 'HOSTNAME',
  7: 'IS_DBA',
  8: 'USERS',
  9: 'PASSWORDS',
  10: 'PRIVILEGES',
  11: 'ROLES',
  12: 'DBS',
  13: 'TABLES',
  14: 'COLUMNS',
  15: 'SCHEMA',
  16: 'COUNT',
  17: 'DUMP_TABLE',
  18: 'SEARCH_TABLE',
  19: 'SEARCH_COLUMN',
  20: 'SEARCH_DB',
  21: 'STATEMENTS',
  24: 'SQL_QUERY',
  25: 'FILE_READ',
  26: 'FILE_WRITE',
  28: 'TECHNIQUES',
  29: 'OS',
  30: 'REG_READ',
}

export default function TaskDetail() {
  const { taskId } = useParams<{ taskId: string }>()
  const navigate = useNavigate()

  const statusQuery = useQuery({
    queryKey: ['sqlmap-task-status', taskId],
    queryFn: () => request.get(`/sqlmap/proxy/scan/${taskId}/status`) as Promise<ScanStatus>,
    enabled: Boolean(taskId),
    refetchInterval: 3000,
  })

  const dataQuery = useQuery({
    queryKey: ['sqlmap-task-data', taskId],
    queryFn: () => request.get(`/sqlmap/proxy/scan/${taskId}/data`) as Promise<ScanData>,
    enabled: Boolean(taskId),
    refetchInterval: 5000,
  })

  const status = statusQuery.data ?? null
  const scanData = dataQuery.data ?? null
  const loading = dataQuery.isLoading

  const fetchStatus = () => statusQuery.refetch()
  const fetchData = () => dataQuery.refetch()

  if (!taskId) {
    return <Result status="warning" title="缺少 taskId" />
  }

  // 按 content_type 分组
  const groupedData = (scanData?.data || []).reduce<Record<number, ScanDataItem[]>>((acc, item) => {
    if (!acc[item.type]) acc[item.type] = []
    acc[item.type].push(item)
    return acc
  }, {})

  // 提取注入点（TECHNIQUES = 28）
  const injections = (groupedData[28] || []).flatMap((item) => {
    const v = item.value
    return Array.isArray(v) ? v as any[] : []
  })

  // 提取错误列表
  const errors = scanData?.error || []

  const STATUS_TEXT: Record<string, { color: string; text: string }> = {
    'running': { color: palette.accentText, text: '运行中' },
    'terminated': { color: palette.label2, text: '已终止' },
    'not running': { color: palette.orange, text: '未启动' },
  }

  const tabItems = [
    {
      key: 'log',
      label: <span><FileTextOutlined /> 实时日志</span>,
      children: <LiveLogViewer taskId={taskId} />,
    },
    {
      key: 'data',
      label: <span><InfoCircleOutlined /> 注入结果 ({injections.length})</span>,
      children: (
        <div>
          {injections.length === 0 ? (
            <Empty description={status?.status === 'running' ? '扫描进行中，暂无注入点...' : '暂无注入点'} />
          ) : (
            injections.map((inj, i) => <InjectionCard key={i} injection={inj} />)
          )}
        </div>
      ),
    },
    {
      key: 'enumeration',
      label: <span><DatabaseOutlined /> 枚举数据</span>,
      children: <EnumerationPanel groupedData={groupedData} taskId={taskId} />,
    },
    {
      key: 'filesystem',
      label: <span><FolderOpenOutlined /> 文件系统</span>,
      children: <FilesystemPanel groupedData={groupedData} taskId={taskId} />,
    },
    {
      key: 'takeover',
      label: <span><DesktopOutlined /> OS 接管</span>,
      children: <OSTakeoverPanel groupedData={groupedData} taskId={taskId} />,
    },
    {
      key: 'errors',
      label: (
        <span>
          <AlertOutlined /> 错误 ({errors.length})
        </span>
      ),
      children: (
        <Card size="small">
          {errors.length === 0 ? (
            <Empty description="无错误" image={Empty.PRESENTED_IMAGE_SIMPLE} />
          ) : (
            <List
              size="small"
              dataSource={errors}
              renderItem={(err) => (
                <List.Item>
                  <Text type="danger" style={{ fontFamily: 'var(--skx-font-mono)', fontSize: 12 }}>
                    {err}
                  </Text>
                </List.Item>
              )}
            />
          )}
        </Card>
      ),
    },
  ]

  return (
    <div>
      {/* 顶部状态栏 */}
      <Card
        size="small"
        style={{ marginBottom: 12 }}
        title={
          <Space>
            <Button
              type="text"
              icon={<ArrowLeftOutlined />}
              aria-label="返回 SQL 注入任务列表"
              onClick={() => navigate('/offense/exploit')}
            />
            <BugOutlined style={{ color: 'var(--skx-label-2)' }} />
            <Text strong>任务详情</Text>
            <Tooltip title={taskId}>
              <Text code style={{ fontSize: 12 }}>{taskId.slice(0, 16)}...</Text>
            </Tooltip>
          </Space>
        }
        extra={
          <Space>
            {status && (
              <span className="skx-status" style={{ color: STATUS_TEXT[status.status]?.color || palette.label2 }}>
                {STATUS_TEXT[status.status]?.text || status.status}
              </span>
            )}
            {status?.returncode !== undefined && status?.returncode !== 0 && (
              <Tag color="red">rc={status.returncode}</Tag>
            )}
            <Tooltip title="刷新状态与数据">
              <Button size="small" icon={<ReloadOutlined />} aria-label="刷新任务状态与数据" onClick={() => { fetchStatus(); fetchData() }} loading={loading} />
            </Tooltip>
          </Space>
        }
      >
        <Paragraph type="secondary" style={{ margin: 0, fontSize: 12 }}>
          共 {scanData?.data?.length || 0} 条数据项，{injections.length} 个注入点，{errors.length} 条错误
        </Paragraph>
      </Card>

      <Card styles={{ body: { padding: 12 } }}>
        <Tabs items={tabItems} defaultActiveKey="log" size="large" destroyInactiveTabPane={false} />
      </Card>
    </div>
  )
}
