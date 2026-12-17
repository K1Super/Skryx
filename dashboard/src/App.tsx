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
  SafetyCertificateOutlined,
  SafetyOutlined,
  AlertOutlined,
  LineChartOutlined,
  NodeIndexOutlined,
  UserOutlined,
  LogoutOutlined,
  LockOutlined,
  PlusOutlined,
  AuditOutlined,
  SendOutlined,
} from '@ant-design/icons'
import { Outlet, useNavigate, useLocation } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import NotificationBell from './components/NotificationBell'
import ChangePasswordModal from './components/ChangePasswordModal'
import { PageActionsProvider } from './components/PageActions'
import { useAuth } from './auth/AuthContext'
import { useLiveEvents } from './hooks/liveEvents'
import request, { extractErrorMessage } from './utils/request'
import type { TaskListResponse } from './pages/scan/taskUtils'

const { Header, Sider, Content } = Layout

const SIDER_WIDTH = 236

// 页面说明统一由应用外壳渲染到顶部状态栏左侧，页面内不再重复标题与说明
const PAGE_CONTEXT: Array<{ path: string; description: string }> = [
  { path: '/', description: '引擎运行态、任务进度与最近发现' },
  { path: '/offense/campaigns/new', description: '配置扫描参数后启动任务，系统将自动执行信息收集 → 爬虫抓取 → 漏洞检测 → 结果分析' },
  { path: '/offense/campaigns', description: '全部历史任务与运行状态' },
  { path: '/offense/templates', description: '检索官方与自定义模板，可携带选择结果创建扫描任务' },
  { path: '/offense/findings', description: '按任务查看漏洞明细、分布与修复对比' },
  { path: '/reports', description: '保存任务与漏洞快照，预览或导出 HTML / PDF' },
  { path: '/offense/exploit', description: 'sqlmap 引擎驱动的注入检测、枚举与接管' },
  { path: '/offense/proxy', description: '捕获浏览器流量并一键投递扫描' },
  { path: '/offense/replay', description: '对授权目标发起只读重放，响应正文自动留存为证据' },
  { path: '/shield/sites', description: '接入防护站点、验证域名归属并切换观察或阻断模式' },
  { path: '/shield/events', description: '查看规则命中、阻断、限速与防护异常事件' },
  { path: '/closure/proposals', description: '把授权发现转换为防护规则，编译诊断通过后进入观测、回放与晋级' },
  { path: '/closure/coverage', description: '防护覆盖率、验证覆盖率、有效率与误报率，按漏洞类与站点拆分' },
  { path: '/assets/authorizations', description: '维护授权资产与有效期，扫描任务必须绑定有效授权' },
  { path: '/approvals', description: 'S2/S3 高危动作的一次性审批与执行范围限制' },
  { path: '/settings', description: '引擎运行状态与本地配置' },
]

const App: React.FC = () => {
  const navigate = useNavigate()
  const location = useLocation()
  const { status, logout } = useAuth()
  useLiveEvents()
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
      key: '/offense/campaigns',
      icon: <ScanOutlined />,
      label: navLabel('扫描任务', runningCount),
    },
    { key: '/offense/templates', icon: <AppstoreOutlined />, label: '模板中心' },
    { type: 'divider' },
    { key: '/offense/findings', icon: <BugOutlined />, label: '漏洞' },
    { key: '/reports', icon: <FileTextOutlined />, label: '报告中心' },
    { type: 'divider' },
    { key: '/offense/exploit', icon: <DatabaseOutlined />, label: 'SQLMap 注入' },
    { type: 'divider' },
    { key: '/assets/authorizations', icon: <SafetyCertificateOutlined />, label: '资产与授权' },
    { key: '/approvals', icon: <AuditOutlined />, label: '审批' },
    { key: '/offense/proxy', icon: <ApiOutlined />, label: '被动代理' },
    { key: '/offense/replay', icon: <SendOutlined />, label: '请求重放' },
    { type: 'divider' },
    { key: '/shield/sites', icon: <SafetyOutlined />, label: '防护站点' },
    { key: '/shield/events', icon: <AlertOutlined />, label: '防护事件' },
    { key: '/closure/proposals', icon: <NodeIndexOutlined />, label: '闭环提案' },
    { key: '/closure/coverage', icon: <LineChartOutlined />, label: '闭环覆盖' },
    { type: 'divider' },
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
            onClick={() => navigate('/offense/campaigns/new')}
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
            className={`skx-sidebar-icon${location.pathname.startsWith('/settings') ? ' is-active' : ''}`}
            title="系统设置"
            aria-label="系统设置"
            onClick={() => navigate('/settings')}
          >
            <SettingOutlined />
          </button>

          <Dropdown menu={{ items: userMenuItems }} placement="topRight" trigger={['click']}>
            <button
              type="button"
              className="skx-sidebar-icon skx-sidebar-account"
              title={status?.username || '管理员'}
              aria-label="账户菜单"
            >
              <Avatar size={22} className="skx-avatar" icon={<UserOutlined />} />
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
