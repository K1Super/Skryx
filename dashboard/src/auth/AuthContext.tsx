import React, { createContext, useCallback, useContext, useEffect, useMemo } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import request from '../utils/request'

export interface AuthStatus {
  initialized: boolean
  authenticated: boolean
  username?: string
}

interface AuthContextValue {
  status?: AuthStatus
  loading: boolean
  failed: boolean
  reload: () => void
  login: (username: string, password: string) => Promise<void>
  setup: (username: string, password: string) => Promise<void>
  logout: () => Promise<void>
  changePassword: (currentPassword: string, newPassword: string) => Promise<void>
}

const AUTH_QUERY_KEY = ['auth', 'status'] as const

const AuthContext = createContext<AuthContextValue | null>(null)

/**
 * 管理台登录状态的唯一来源：路由守卫、账户菜单与登录页都从这里读取，
 * 避免各页面各自请求状态造成登录态不一致。
 */
export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const queryClient = useQueryClient()
  const statusQuery = useQuery<AuthStatus>({
    queryKey: AUTH_QUERY_KEY,
    queryFn: () => request.get('/auth/status') as Promise<AuthStatus>,
    retry: false,
    staleTime: 30000,
    refetchOnWindowFocus: false,
  })

  useEffect(() => {
    const handleUnauthorized = () => {
      queryClient.setQueryData<AuthStatus>(AUTH_QUERY_KEY, (current) => ({
        initialized: current?.initialized ?? true,
        authenticated: false,
      }))
    }
    window.addEventListener('skx:unauthorized', handleUnauthorized)
    return () => window.removeEventListener('skx:unauthorized', handleUnauthorized)
  }, [queryClient])

  const login = useCallback(async (username: string, password: string) => {
    await request.post('/auth/login', { username, password })
    await queryClient.invalidateQueries({ queryKey: AUTH_QUERY_KEY })
  }, [queryClient])

  const setup = useCallback(async (username: string, password: string) => {
    await request.post('/auth/setup', { username, password })
    await queryClient.invalidateQueries({ queryKey: AUTH_QUERY_KEY })
  }, [queryClient])

  const logout = useCallback(async () => {
    await request.post('/auth/logout')
    // 退出后丢弃上一会话加载过的扫描、报告与流量数据，避免残留可见
    queryClient.clear()
    queryClient.setQueryData<AuthStatus>(AUTH_QUERY_KEY, (current) => ({
      initialized: current?.initialized ?? true,
      authenticated: false,
    }))
  }, [queryClient])

  const changePassword = useCallback(async (currentPassword: string, newPassword: string) => {
    await request.post('/auth/password', {
      current_password: currentPassword,
      new_password: newPassword,
    })
  }, [])

  const value = useMemo<AuthContextValue>(() => ({
    status: statusQuery.data,
    loading: statusQuery.isLoading,
    failed: statusQuery.isError,
    reload: () => { void statusQuery.refetch() },
    login,
    setup,
    logout,
    changePassword,
  }), [statusQuery.data, statusQuery.isLoading, statusQuery.isError, statusQuery.refetch, login, setup, logout, changePassword])

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export const useAuth = (): AuthContextValue => {
  const context = useContext(AuthContext)
  if (!context) {
    throw new Error('useAuth 必须在 AuthProvider 内使用')
  }
  return context
}
