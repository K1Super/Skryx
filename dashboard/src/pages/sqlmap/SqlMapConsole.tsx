/**
 * SqlMapConsole - SQLMap 注入平台主控台
 *
 * 布局：
 *   - 顶部：渐变标题卡 + sqlmap 引擎状态徽章（运行中/未运行、PID、版本）
 *   - Tabs：新建任务 / 任务列表 / Tamper 库 / DBMS 浏览 / 技术指南
 *   - 底部：根据 Tab 渲染对应子页面
 *
 * 导航说明：
 *   - 侧边栏"SQLMap 注入"为单一入口，模块切换在页面 Tabs 内完成
 *   - 创建任务成功后自动跳转到 /sqlmap/tasks/:taskId 独立详情页
 */

import React, { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Card, Tabs, Badge, Tag, Tooltip, Spin, Button } from 'antd'
import {
  BugOutlined, ThunderboltOutlined,
  AppstoreOutlined, DatabaseOutlined, BookOutlined,
  ReloadOutlined,
} from '@ant-design/icons'
import { useNavigate } from 'react-router-dom'
import request from '../../utils/request'
import { SQLMAP_API } from './constants'
import { palette } from '../../lib/design'
import PageActions from '../../components/PageActions'
import NewTask from './NewTask'
import TaskList from './TaskList'
import TamperLibrary from './TamperLibrary'
import DbmsBrowser from './DbmsBrowser'
import TechniquesGuide from './TechniquesGuide'

// 引擎状态
interface EngineStatus {
  running: boolean
  host: string
  port: number
  pid?: number
  python: string
  started_at?: string
  sqlmap_root: string
  version?: string
}

const SqlMapConsole: React.FC = () => {
  const navigate = useNavigate()
  const [activeTab, setActiveTab] = useState('new-task')

  const statusQuery = useQuery({
    queryKey: ['sqlmap-status'],
    queryFn: () => request.get(SQLMAP_API.STATUS) as Promise<EngineStatus>,
    refetchInterval: 5000,
  })
  const status = statusQuery.error ? null : (statusQuery.data ?? null)
  const loading = statusQuery.isFetching

  // 创建任务成功后跳转到独立详情页（不在 Tabs 内显示）
  const handleTaskCreated = (taskId: string) => {
    navigate(`/offense/exploit/${taskId}`)
  }

  const tabItems = [
    {
      key: 'new-task',
      label: (
        <span>
          <ThunderboltOutlined /> 新建任务
        </span>
      ),
      children: <NewTask onTaskCreated={handleTaskCreated} />,
    },
    {
      key: 'task-list',
      label: (
        <span>
          <AppstoreOutlined /> 任务列表
        </span>
      ),
      children: <TaskList />,
    },
    {
      key: 'tampers',
      label: (
        <span>
          <BugOutlined /> Tamper 库
        </span>
      ),
      children: <TamperLibrary />,
    },
    {
      key: 'dbms',
      label: (
        <span>
          <DatabaseOutlined /> DBMS 浏览
        </span>
      ),
      children: <DbmsBrowser />,
    },
    {
      key: 'techniques',
      label: (
        <span>
          <BookOutlined /> 技术指南
        </span>
      ),
      children: <TechniquesGuide />,
    },
  ]

  return (
    <div>
      <PageActions>
        <div className="skx-toolbar-group" style={{ gap: 12 }}>
          {loading ? (
            <Spin size="small" />
          ) : status ? (
            <>
              <Tooltip title={`PID: ${status.pid || 'N/A'}\nPython: ${status.python}\nRoot: ${status.sqlmap_root}`}>
                <Badge
                  status={status.running ? 'success' : 'error'}
                  text={
                    <span style={{ color: status.running ? palette.green : palette.red, fontWeight: 500 }}>
                      {status.running ? '引擎运行中' : '引擎未运行'}
                    </span>
                  }
                />
              </Tooltip>
              {status.version && <Tag>sqlmap v{status.version}</Tag>}
              {status.running && <Tag>{status.host}:{status.port}</Tag>}
            </>
          ) : (
            <Badge
              status="error"
              text={<span style={{ color: palette.red }}>引擎未运行</span>}
            />
          )}
          <Button
            icon={<ReloadOutlined />}
            onClick={() => statusQuery.refetch()}
            loading={statusQuery.isFetching}
          >
            刷新状态
          </Button>
        </div>
      </PageActions>

      <Card styles={{ body: { padding: 16 } }}>
        <Tabs
          activeKey={activeTab}
          onChange={setActiveTab}
          items={tabItems}
          size="large"
          destroyInactiveTabPane={false}
        />
      </Card>
    </div>
  )
}

export default SqlMapConsole
