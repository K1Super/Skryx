import axios from 'axios'
import { message } from 'antd'

const request = axios.create({
  baseURL: '/api',
  timeout: 30000,
  withCredentials: true,
  headers: {
    'Content-Type': 'application/json',
  },
})

// 请求拦截器
request.interceptors.request.use(
  (config) => {
    return config
  },
  (error) => {
    return Promise.reject(error)
  }
)

// 响应拦截器：后端直接返回数据，无需校验code字段
request.interceptors.response.use(
  (response) => {
    return response.data
  },
  (error) => {
    const status = error.response?.status
    const url: string = error.config?.url || ''
    // 登录、初始化与状态查询的 401 属于预期结果，其余 401 统一收敛为登录失效
    const isAuthEntry = ['/auth/login', '/auth/setup', '/auth/status'].some((path) => url.startsWith(path))
    const isAuthCall = url.startsWith('/auth/')
    if (status === 401 && !isAuthEntry) {
      window.dispatchEvent(new Event('skx:unauthorized'))
    }
    if (!isAuthCall && status !== 401) {
      message.error(extractErrorMessage(error, error.message || '网络错误'))
    }
    return Promise.reject(error)
  }
)

/** 提取后端统一错误结构中的可展示文案 */
export const extractErrorMessage = (error: unknown, fallback: string): string => {
  const detail = (error as { response?: { data?: { error?: string } } })?.response?.data?.error
  return detail || fallback
}

export default request
