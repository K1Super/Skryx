import React, { useMemo, useState } from 'react'
import { Button, Form, Input, Spin } from 'antd'
import { LockOutlined, UserOutlined } from '@ant-design/icons'
import { Navigate, useLocation, useNavigate } from 'react-router-dom'
import { useAuth } from '../../auth/AuthContext'
import { extractErrorMessage } from '../../utils/request'

interface AuthFormValues {
  username: string
  password: string
  confirmPassword?: string
}

const USERNAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$/

const Brand: React.FC = () => (
  <div className="skx-auth-brand">
    <img className="skx-auth-mark" src="/favicon.ico" alt="Skryx" />
    <span>
      <span className="skx-auth-wordmark">Skryx</span>
      <span className="skx-auth-tagline">Security Platform</span>
    </span>
  </div>
)

/** 未登录入口：首次部署呈现初始化表单，其余情况呈现登录表单。 */
const Login: React.FC = () => {
  const { status, loading, failed, reload, login, setup } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const [form] = Form.useForm<AuthFormValues>()
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState('')

  const setupMode = status ? !status.initialized : false
  const target = useMemo(() => {
    const from = (location.state as { from?: string } | null)?.from
    return from && from !== '/login' ? from : '/'
  }, [location.state])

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
        <div className="skx-auth-panel">
          <Brand />
          <div className="skx-auth-rule" />
          <h1 className="skx-auth-title">无法连接扫描引擎</h1>
          <p className="skx-auth-hint">请确认扫描引擎与数据库已启动后重试</p>
          <Button type="primary" block onClick={reload}>重试</Button>
          <div className="skx-auth-foot">
            <span>Skryx · 本地原生部署</span>
            <span>仅限已授权测试</span>
          </div>
        </div>
      </div>
    )
  }

  if (status?.authenticated) {
    return <Navigate to={target} replace />
  }

  const handleFinish = async (values: AuthFormValues) => {
    setError('')
    setSubmitting(true)
    try {
      if (setupMode) {
        await setup(values.username.trim(), values.password)
      } else {
        await login(values.username.trim(), values.password)
      }
      navigate(target, { replace: true })
    } catch (err) {
      setError(extractErrorMessage(err, setupMode ? '初始化失败' : '登录失败'))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="skx-auth">
      <div className="skx-auth-panel">
        <Brand />
        <div className="skx-auth-rule" />
        <h1 className="skx-auth-title">{setupMode ? '初始化管理员' : '管理员登录'}</h1>
        <p className="skx-auth-hint">
          {setupMode ? '首次部署需要创建唯一管理员账户，密码至少 12 个字符' : '使用管理员账户进入 Skryx 控制台'}
        </p>

        <Form form={form} layout="vertical" requiredMark={false} onFinish={handleFinish}>
          <Form.Item
            name="username"
            label="用户名"
            rules={[
              { required: true, message: '请输入用户名' },
              { pattern: USERNAME_PATTERN, message: '3-32 位字母、数字、点、下划线或短横线' },
            ]}
          >
            <Input prefix={<UserOutlined />} autoComplete="username" />
          </Form.Item>

          <Form.Item
            name="password"
            label="密码"
            rules={[
              { required: true, message: '请输入密码' },
              { min: 12, message: '密码至少 12 个字符' },
              { max: 128, message: '密码不能超过 128 个字符' },
            ]}
          >
            <Input.Password prefix={<LockOutlined />} autoComplete={setupMode ? 'new-password' : 'current-password'} />
          </Form.Item>

          {setupMode && (
            <Form.Item
              name="confirmPassword"
              label="确认密码"
              dependencies={['password']}
              rules={[
                { required: true, message: '请再次输入密码' },
                ({ getFieldValue }) => ({
                  validator(_, value) {
                    if (!value || getFieldValue('password') === value) {
                      return Promise.resolve()
                    }
                    return Promise.reject(new Error('两次输入的密码不一致'))
                  },
                }),
              ]}
            >
              <Input.Password prefix={<LockOutlined />} autoComplete="new-password" />
            </Form.Item>
          )}

          <div className="skx-auth-error" role="alert">{error}</div>

          <Button type="primary" htmlType="submit" block loading={submitting} className="skx-auth-submit">
            {setupMode ? '创建管理员并登录' : '登录'}
          </Button>
        </Form>

        <div className="skx-auth-foot">
          <span>Skryx · 本地原生部署</span>
          <span>仅限已授权测试</span>
        </div>
      </div>
    </div>
  )
}

export default Login
