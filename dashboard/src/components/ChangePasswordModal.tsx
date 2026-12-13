import React, { useEffect, useState } from 'react'
import { Form, Input, Modal, message } from 'antd'
import { useAuth } from '../auth/AuthContext'
import { extractErrorMessage } from '../utils/request'

interface ChangePasswordValues {
  currentPassword: string
  newPassword: string
  confirmPassword: string
}

interface ChangePasswordModalProps {
  open: boolean
  onClose: () => void
}

/** 修改唯一管理员口令；成功后服务端会吊销其他会话，当前会话保留。 */
const ChangePasswordModal: React.FC<ChangePasswordModalProps> = ({ open, onClose }) => {
  const [form] = Form.useForm<ChangePasswordValues>()
  const { changePassword } = useAuth()
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    if (open) {
      form.resetFields()
    }
  }, [open, form])

  const handleOk = async () => {
    let values: ChangePasswordValues
    try {
      values = await form.validateFields()
    } catch {
      return
    }
    setSubmitting(true)
    try {
      await changePassword(values.currentPassword, values.newPassword)
      message.success('密码已更新，其他会话已失效')
      onClose()
    } catch (err) {
      message.error(extractErrorMessage(err, '修改密码失败'))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Modal
      title="修改密码"
      open={open}
      onCancel={onClose}
      onOk={handleOk}
      okText="更新密码"
      cancelText="取消"
      confirmLoading={submitting}
      destroyOnClose
      maskClosable={false}
      width={420}
    >
      <Form form={form} layout="vertical" preserve={false}>
        <Form.Item
          name="currentPassword"
          label="当前密码"
          rules={[{ required: true, message: '请输入当前密码' }]}
        >
          <Input.Password autoComplete="current-password" />
        </Form.Item>
        <Form.Item
          name="newPassword"
          label="新密码"
          rules={[
            { required: true, message: '请输入新密码' },
            { min: 12, message: '密码至少 12 个字符' },
            { max: 128, message: '密码不能超过 128 个字符' },
          ]}
        >
          <Input.Password autoComplete="new-password" />
        </Form.Item>
        <Form.Item
          name="confirmPassword"
          label="确认新密码"
          dependencies={['newPassword']}
          rules={[
            { required: true, message: '请再次输入新密码' },
            ({ getFieldValue }) => ({
              validator(_, value) {
                if (!value || getFieldValue('newPassword') === value) {
                  return Promise.resolve()
                }
                return Promise.reject(new Error('两次输入的密码不一致'))
              },
            }),
          ]}
        >
          <Input.Password autoComplete="new-password" />
        </Form.Item>
      </Form>
    </Modal>
  )
}

export default ChangePasswordModal
