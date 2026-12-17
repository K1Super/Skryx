import React from 'react'
import { Routes, Route, Navigate, useLocation, useParams } from 'react-router-dom'
import { Spin } from 'antd'
import App from '../App'
import RequireAuth from '../components/RequireAuth'

// 页面组件（懒加载）
const Login = React.lazy(() => import('../pages/auth/Login'))
const Dashboard = React.lazy(() => import('../pages/Dashboard'))
const CreateScanTask = React.lazy(() => import('../pages/scan/CreateTask'))
const ScanTaskList = React.lazy(() => import('../pages/scan/TaskList'))
const TemplateCenter = React.lazy(() => import('../pages/templates/TemplateCenter'))
const VulnCenter = React.lazy(() => import('../pages/vulns/VulnCenter'))
const VulnDetailView = React.lazy(() => import('../pages/vulns/VulnDetailView'))
const Reports = React.lazy(() => import('../pages/reports/Reports'))
const ProxyPanel = React.lazy(() => import('../pages/proxy/ProxyPanel'))
const Settings = React.lazy(() => import('../pages/settings/Settings'))
const Authorizations = React.lazy(() => import('../pages/authz/Authorizations'))
const Approvals = React.lazy(() => import('../pages/offense/Approvals'))
const Replay = React.lazy(() => import('../pages/offense/Replay'))
const ShieldSites = React.lazy(() => import('../pages/shield/Sites'))
const ShieldEvents = React.lazy(() => import('../pages/shield/Events'))
const LoopProposals = React.lazy(() => import('../pages/closure/Proposals'))
const ClosureCoverage = React.lazy(() => import('../pages/closure/Coverage'))

// SQLMap 集成页面
const SqlMapConsole = React.lazy(() => import('../pages/sqlmap/SqlMapConsole'))
const SqlMapTaskDetail = React.lazy(() => import('../pages/sqlmap/TaskDetail'))

// 加载中组件
const Loading: React.FC = () => (
  <div style={{ textAlign: 'center', padding: 100 }}>
    <Spin size="large" tip="加载中..." />
  </div>
)

// 旧漏洞路径统一收敛到漏洞工作台，并保留 task_id / baseline 等查询参数
const LegacyVulnRedirect: React.FC = () => {
  const { search } = useLocation()
  const params = new URLSearchParams(search)
  params.delete('view')
  const nextSearch = params.toString()
  return <Navigate to={`/offense/findings${nextSearch ? `?${nextSearch}` : ''}`} replace />
}

// 旧路径保留查询参数跳转到新信息架构，避免书签与外部链接失效。
const RedirectKeepSearch: React.FC<{ to: string }> = ({ to }) => {
  const { search } = useLocation()
  return <Navigate to={`${to}${search}`} replace />
}

// SQLMap 任务详情旧路径保留 taskId，跳转到新的利用详情路由。
const LegacySqlmapTaskRedirect: React.FC = () => {
  const { taskId } = useParams()
  return <Navigate to={taskId ? `/offense/exploit/${taskId}` : '/offense/exploit'} replace />
}

const AppRoutes: React.FC = () => {
  return (
    <Routes>
      <Route
        path="/login"
        element={
          <React.Suspense fallback={<Loading />}>
            <Login />
          </React.Suspense>
        }
      />
      <Route element={<RequireAuth><App /></RequireAuth>}>
        <Route
          index
          element={
            <React.Suspense fallback={<Loading />}>
              <Dashboard />
            </React.Suspense>
          }
        />
        <Route
          path="/offense/campaigns/new"
          element={
            <React.Suspense fallback={<Loading />}>
              <CreateScanTask />
            </React.Suspense>
          }
        />
        <Route
          path="/offense/campaigns"
          element={
            <React.Suspense fallback={<Loading />}>
              <ScanTaskList />
            </React.Suspense>
          }
        />
        <Route
          path="/offense/templates"
          element={
            <React.Suspense fallback={<Loading />}>
              <TemplateCenter />
            </React.Suspense>
          }
        />
        <Route
          path="/offense/findings"
          element={
            <React.Suspense fallback={<Loading />}>
              <VulnCenter />
            </React.Suspense>
          }
        />
        <Route
          path="/offense/findings/:id"
          element={
            <React.Suspense fallback={<Loading />}>
              <VulnDetailView />
            </React.Suspense>
          }
        />
        <Route path="/vulnerabilities/list" element={<LegacyVulnRedirect />} />
        <Route path="/vulnerabilities/statistics" element={<LegacyVulnRedirect />} />
        <Route path="/vulnerabilities/compare" element={<LegacyVulnRedirect />} />
        <Route
          path="/reports"
          element={
            <React.Suspense fallback={<Loading />}>
              <Reports />
            </React.Suspense>
          }
        />
        <Route
          path="/offense/proxy"
          element={
            <React.Suspense fallback={<Loading />}>
              <ProxyPanel />
            </React.Suspense>
          }
        />
        <Route
          path="/offense/replay"
          element={
            <React.Suspense fallback={<Loading />}>
              <Replay />
            </React.Suspense>
          }
        />
        <Route
          path="/shield/sites"
          element={
            <React.Suspense fallback={<Loading />}>
              <ShieldSites />
            </React.Suspense>
          }
        />
        <Route
          path="/shield/events"
          element={
            <React.Suspense fallback={<Loading />}>
              <ShieldEvents />
            </React.Suspense>
          }
        />
        <Route
          path="/closure/proposals"
          element={
            <React.Suspense fallback={<Loading />}>
              <LoopProposals />
            </React.Suspense>
          }
        />
        <Route
          path="/closure/coverage"
          element={
            <React.Suspense fallback={<Loading />}>
              <ClosureCoverage />
            </React.Suspense>
          }
        />
        <Route
          path="/assets/authorizations"
          element={
            <React.Suspense fallback={<Loading />}>
              <Authorizations />
            </React.Suspense>
          }
        />
        <Route
          path="/approvals"
          element={
            <React.Suspense fallback={<Loading />}>
              <Approvals />
            </React.Suspense>
          }
        />
        {/* SQLMap 集成路由 - 单一入口，页面内 Tabs 负责模块切换 */}
        <Route
          path="/offense/exploit"
          element={
            <React.Suspense fallback={<Loading />}>
              <SqlMapConsole />
            </React.Suspense>
          }
        />
        <Route
          path="/offense/exploit/:taskId"
          element={
            <React.Suspense fallback={<Loading />}>
              <SqlMapTaskDetail />
            </React.Suspense>
          }
        />
        <Route
          path="/settings"
          element={
            <React.Suspense fallback={<Loading />}>
              <Settings />
            </React.Suspense>
          }
        />
        {/* 旧路径重定向：P1 信息架构迁移后仍保持兼容 */}
        <Route path="/scan/create" element={<RedirectKeepSearch to="/offense/campaigns/new" />} />
        <Route path="/scan/list" element={<RedirectKeepSearch to="/offense/campaigns" />} />
        <Route path="/scan/active" element={<Navigate to="/offense/campaigns?status=active" replace />} />
        <Route path="/templates" element={<RedirectKeepSearch to="/offense/templates" />} />
        <Route path="/vulnerabilities" element={<LegacyVulnRedirect />} />
        <Route path="/proxy" element={<RedirectKeepSearch to="/offense/proxy" />} />
        <Route path="/sqlmap" element={<RedirectKeepSearch to="/offense/exploit" />} />
        <Route path="/sqlmap/tasks/:taskId" element={<LegacySqlmapTaskRedirect />} />
        <Route path="/authorizations" element={<RedirectKeepSearch to="/assets/authorizations" />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}

export default AppRoutes
