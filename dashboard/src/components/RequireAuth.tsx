import React from 'react'
import { Button, Spin } from 'antd'
import { Navigate, useLocation } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'

/**
 * 应用外壳的登录守卫：未初始化时进入初始化页，未登录时回到登录页，
 * 登录失效由请求拦截器触发状态更新后自动生效。
 */
const RequireAuth: React.FC<{ children: React.ReactElement }> = ({ children }) => {
  const { status, loading, failed, reload } = useAuth()
  const location = useLocation()

  if (loading) {
    return (
      <div className="skx-auth">
        <div className="skx-auth-panel skx-auth-center">
          <Spin size="large" />
        </div>
      </div>
    )
  }

  if (failed) {
    return (
      <div className="skx-auth">
        <div className="skx-auth-panel skx-auth-center">
          <h1 className="skx-auth-title">无法连接扫描引擎</h1>
          <p className="skx-auth-hint">请确认扫描引擎与数据库已启动</p>
          <Button type="primary" onClick={reload}>重试</Button>
        </div>
      </div>
    )
  }

  if (!status?.initialized || !status.authenticated) {
    return (
      <Navigate
        to="/login"
        replace
        state={{ from: `${location.pathname}${location.search}` }}
      />
    )
  }

  return children
}

export default RequireAuth
