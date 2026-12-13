import React from 'react'
import { Routes, Route, Navigate, useLocation } from 'react-router-dom'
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
const Reports = React.lazy(() => import('../pages/reports/Reports'))
const ProxyPanel = React.lazy(() => import('../pages/proxy/ProxyPanel'))
const Settings = React.lazy(() => import('../pages/settings/Settings'))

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
  return <Navigate to={`/vulnerabilities${nextSearch ? `?${nextSearch}` : ''}`} replace />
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
          path="/scan/create"
          element={
            <React.Suspense fallback={<Loading />}>
              <CreateScanTask />
            </React.Suspense>
          }
        />
        <Route
          path="/scan/list"
          element={
            <React.Suspense fallback={<Loading />}>
              <ScanTaskList />
            </React.Suspense>
          }
        />
        <Route path="/scan/active" element={<Navigate to="/scan/list?status=active" replace />} />
        <Route
          path="/templates"
          element={
            <React.Suspense fallback={<Loading />}>
              <TemplateCenter />
            </React.Suspense>
          }
        />
        <Route
          path="/vulnerabilities"
          element={
            <React.Suspense fallback={<Loading />}>
              <VulnCenter />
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
          path="/proxy"
          element={
            <React.Suspense fallback={<Loading />}>
              <ProxyPanel />
            </React.Suspense>
          }
        />
        {/* SQLMap 集成路由 - 单一入口，页面内 Tabs 负责模块切换 */}
        <Route
          path="/sqlmap"
          element={
            <React.Suspense fallback={<Loading />}>
              <SqlMapConsole />
            </React.Suspense>
          }
        />
        <Route
          path="/sqlmap/tasks/:taskId"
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
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}

export default AppRoutes
