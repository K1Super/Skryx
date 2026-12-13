import React, { useState } from 'react'
import { Layout, Menu, Avatar, Dropdown, message, Modal } from 'antd'
import type { MenuProps } from 'antd'
import {
  CompassOutlined,
  ScanOutlined,
  AppstoreOutlined,
  BugOutlined,
  FileTextOutlined,
  DatabaseOutlined,
  ApiOutlined,
  SettingOutlined,
  UserOutlined,
  LogoutOutlined,
  LockOutlined,
  PlusOutlined,
  DownOutlined,
} from '@ant-design/icons'
import { Outlet, useNavigate, useLocation } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import NotificationBell from './components/NotificationBell'
import ChangePasswordModal from './components/ChangePasswordModal'
import { PageActionsProvider } from './components/PageActions'
import { useAuth } from './auth/AuthContext'
import request, { extractErrorMessage } from './utils/request'
import type { TaskListResponse } from './pages/scan/taskUtils'

const { Header, Sider, Content } = Layout

const SIDER_WIDTH = 236

// 页面说明统一由应用外壳渲染到顶部状态栏左侧，页面内不再重复标题与说明
const PAGE_CONTEXT: Array<{ path: string; description: string }> = [
  { path: '/', description: '引擎运行态、任务进度与最近发现' },
  { path: '/scan/create', description: '配置扫描参数后启动任务，系统将自动执行信息收集 → 爬虫抓取 → 漏洞检测 → 结果分析' },
  { path: '/scan/list', description: '全部历史任务与运行状态' },
  { path: '/templates', description: '检索官方与自定义模板，可携带选择结果创建扫描任务' },
  { path: '/vulnerabilities', description: '按任务查看漏洞明细、分布与修复对比' },
  { path: '/reports', description: '保存任务与漏洞快照，预览或导出 HTML / PDF' },
  { path: '/sqlmap', description: 'sqlmap 引擎驱动的注入检测、枚举与接管' },
  { path: '/proxy', description: '捕获浏览器流量并一键投递扫描' },
  { path: '/settings', description: '引擎运行状态与本地配置' },
]

const App: React.FC = () => {
  const navigate = useNavigate()
  const location = useLocation()
  const { status, logout } = useAuth()
  const [passwordOpen, setPasswordOpen] = useState(false)
  const [actionsSlot, setActionsSlot] = useState<HTMLDivElement | null>(null)

  // 导航只承载进行中任务数量这一条实时信息，其余状态留在页面内
  const activeTasksQuery = useQuery({
    queryKey: ['scan-tasks', 'active'],
    queryFn: () => request.get('/scan/tasks', {
      params: { status: 'active', page: 1, page_size: 50 },
    }) as Promise<TaskListResponse>,
    refetchInterval: 15000,
    retry: false,
  })
  const runningCount = activeTasksQuery.data?.data?.length ?? 0

  const navLabel = (text: string, count?: number) => (
    <span className="skx-nav-label">
      <span>{text}</span>
      {count ? (
        <span className="skx-nav-running" title={`${count} 个进行中任务`}>
          <i />
          {count}
        </span>
      ) : null}
    </span>
  )

  const menuItems: MenuProps['items'] = [
    { key: '/', icon: <CompassOutlined />, label: '态势总览' },
    { type: 'divider' },
    {
      key: '/scan/list',
      icon: <ScanOutlined />,
      label: navLabel('扫描任务', runningCount),
    },
    { key: '/templates', icon: <AppstoreOutlined />, label: '模板中心' },
    { type: 'divider' },
    { key: '/vulnerabilities', icon: <BugOutlined />, label: '漏洞' },
    { key: '/reports', icon: <FileTextOutlined />, label: '报告中心' },
    { type: 'divider' },
    { key: '/sqlmap', icon: <DatabaseOutlined />, label: 'SQLMap 注入' },
    { type: 'divider' },
    { key: '/proxy', icon: <ApiOutlined />, label: '被动代理' },
  ]

  const navKeys = menuItems
    .map((item) => item?.key)
    .filter((key): key is string => typeof key === 'string' && key !== '/')

  const pageDescription = PAGE_CONTEXT
    .filter(({ path }) => (
      path === '/'
        ? location.pathname === '/'
        : location.pathname === path || location.pathname.startsWith(`${path}/`)
    ))
    .sort((left, right) => right.path.length - left.path.length)[0]?.description ?? ''

  const handleLogout = () => {
    Modal.confirm({
      title: '确认退出登录？',
      content: '退出后需要重新登录管理后台。',
      okText: '退出',
      cancelText: '取消',
      okButtonProps: { danger: true },
      onOk: async () => {
        try {
          await logout()
          message.success('已退出登录')
          navigate('/login', { replace: true })
        } catch (error) {
          message.error(extractErrorMessage(error, '退出登录失败'))
        }
      },
    })
  }

  const userMenuItems: MenuProps['items'] = [
    {
      key: 'password',
      label: '修改密码',
      icon: <LockOutlined />,
      onClick: () => setPasswordOpen(true),
    },
    { type: 'divider' },
    { key: 'logout', label: '退出登录', icon: <LogoutOutlined />, danger: true, onClick: handleLogout },
  ]

  const getSelectedKeys = () => {
    const path = location.pathname
    if (path === '/') return ['/']
    // 创建扫描属于扫描动作，归属扫描任务
    if (path.startsWith('/scan')) return ['/scan/list']
    const matched = navKeys
      .filter((key) => path === key || path.startsWith(`${key}/`))
      .sort((left, right) => right.length - left.length)[0]
    return matched ? [matched] : []
  }

  return (
    <Layout className="skx-app" style={{ minHeight: '100vh', background: 'var(--skx-bg)' }}>
      <Sider
        width={SIDER_WIDTH}
        theme="light"
        className="skx-sider"
        style={{
          overflow: 'hidden',
          height: '100vh',
          position: 'fixed',
          left: 0,
          top: 0,
          bottom: 0,
          zIndex: 100,
        }}
      >
        <div className="skx-sidebar-head">
          <button
            type="button"
            className="skx-logo-block"
            title="返回态势总览"
            aria-label="返回态势总览"
            onClick={() => navigate('/')}
          >
            <img className="skx-logo-mark" src="/favicon.ico" alt="Skryx" />
            <span>
              <span className="skx-wordmark">Skryx</span>
              <span className="skx-wordmark-sub">Security Platform</span>
            </span>
          </button>
        </div>

        <div className="skx-sidebar-action">
          <button
            type="button"
            className="skx-create-btn"
            onClick={() => navigate('/scan/create')}
          >
            <PlusOutlined />
            <span>新建扫描</span>
          </button>
        </div>

        <div className="skx-nav-scroll">
          <Menu
            theme="light"
            mode="inline"
            selectedKeys={getSelectedKeys()}
            items={menuItems}
            onClick={({ key }) => navigate(key)}
            className="skx-menu"
          />
        </div>

        <div className="skx-sidebar-foot">
          <NotificationBell />

          <button
            type="button"
            className={`skx-sidebar-item${location.pathname.startsWith('/settings') ? ' is-active' : ''}`}
            onClick={() => navigate('/settings')}
          >
            <SettingOutlined />
            <span>系统设置</span>
          </button>

          <Dropdown menu={{ items: userMenuItems }} placement="topLeft" trigger={['click']}>
            <button type="button" className="skx-sidebar-item skx-sidebar-account" aria-label="登录管理">
              <Avatar size={22} className="skx-avatar" icon={<UserOutlined />} />
              <span>{status?.username || '管理员'}</span>
              <DownOutlined className="skx-sidebar-caret" />
            </button>
          </Dropdown>
        </div>
        </Sider>

      <Layout
        style={{
          marginLeft: SIDER_WIDTH,
          background: 'var(--skx-bg)',
        }}
      >
        <Header className="skx-toolbar">
          <div className="skx-toolbar-context" title={pageDescription || undefined}>
            {pageDescription}
          </div>

          <div className="skx-toolbar-actions" ref={setActionsSlot} />
        </Header>

        <Content className="skx-content">
          <PageActionsProvider container={actionsSlot}>
            <Outlet />
          </PageActionsProvider>
        </Content>
      </Layout>

      <ChangePasswordModal open={passwordOpen} onClose={() => setPasswordOpen(false)} />
    </Layout>
  )
}

export default App
