/**
 * OSTakeoverPanel - 操作系统接管面板
 *
 * 展示 sqlmapapi 返回的 OS 接管相关数据：
 *   - OS (29) - 后端操作系统信息
 *   - OS_SHELL 命令日志（不通过 content_type，需通过日志查看）
 *   - 注册表读取 REG_READ (30) - Windows 注册表读取结果
 *
 * 提供触发按钮：
 *   - os-shell (交互式 shell)
 *   - os-pwn (反弹 Meterpreter)
 *   - priv-esc (权限提升)
 *
 * 注：os-shell 与 os-pwn 是交互式的，实际操作需在 sqlmap 命令行执行；
 * API 模式下我们通过设置选项 + 重启任务来触发一次性 osCmd 命令。
 */

import React from 'react'
import {
  Card, Row, Col, Typography, Empty, Alert, Tag, Form, Input,
  Button, message, Tooltip, Descriptions, Collapse, Tabs, Modal,
} from 'antd'
import {
  DesktopOutlined, GlobalOutlined, BugOutlined,
  RocketOutlined, CrownOutlined, WindowsOutlined,
  CodeOutlined, ReadOutlined,
} from '@ant-design/icons'
import { useMutation } from '@tanstack/react-query'
import request from '../../utils/request'

const { Title, Paragraph, Text } = Typography
const { TextArea } = Input

const CT_OS = 29
const CT_REG_READ = 30

interface ScanDataItem {
  status: number
  type: number
  type_name: string
  value: unknown
}

interface OSTakeoverPanelProps {
  groupedData: Record<number, ScanDataItem[]>
  taskId: string
}

export default function OSTakeoverPanel({ groupedData, taskId }: OSTakeoverPanelProps) {
  const osInfo = groupedData[CT_OS]?.[groupedData[CT_OS]!.length - 1]?.value
  const regRead = groupedData[CT_REG_READ]?.[groupedData[CT_REG_READ]!.length - 1]?.value
  const [osCmdForm] = Form.useForm()

  const runMutation = useMutation({
    mutationFn: async ({ option }: { option: Record<string, boolean | string>; successMessage: string }) => {
      // 设置选项 + 重启任务
      await request.post(`/sqlmap/proxy/option/${taskId}/set`, option)
      await request.post(`/sqlmap/proxy/scan/${taskId}/start`, {})
    },
    onSuccess: (_, { successMessage }) => {
      message.success(successMessage)
    },
    onError: () => {
      message.error('触发失败')
    },
  })

  // 高危能力统一二次确认：命令与动作先回显，确认后才会下发到目标。
  const confirmAndRun = (option: Record<string, boolean | string>, successMessage: string, title: string, content: string) => {
    Modal.confirm({
      title,
      content,
      okText: '确认执行',
      okType: 'danger',
      cancelText: '取消',
      onOk: () => runMutation.mutateAsync({ option, successMessage }).catch(() => undefined),
    })
  }

  const handleRunOSCmd = (cmd: string) => {
    if (runMutation.isPending) return
    confirmAndRun(
      { osCmd: cmd },
      `已触发 osCmd 执行: ${cmd}`,
      '确认执行系统命令',
      `将在目标主机上执行命令：${cmd}`,
    )
  }

  const handleTriggerOSAction = (action: 'osShell' | 'osPwn' | 'privEsc') => {
    if (runMutation.isPending) return
    confirmAndRun(
      { [action]: true },
      `已触发 ${action}（注：交互式 shell 需在 sqlmap 命令行执行）`,
      '确认触发高危操作',
      `将对该任务触发 ${action}，可能在被测主机上执行代码`,
    )
  }

  const tabItems = [
    {
      key: 'overview',
      label: <span><GlobalOutlined /> OS 概览</span>,
      children: (
        <div>
          {osInfo === undefined ? (
            <Empty
              description="未检测到后端 OS 信息（需在创建任务时启用 os 探测）"
              image={Empty.PRESENTED_IMAGE_SIMPLE}
              style={{ padding: 40 }}
            />
          ) : (
            <Descriptions bordered column={1} size="small">
              <Descriptions.Item label="后端 OS">
                <Text code>{String(osInfo)}</Text>
              </Descriptions.Item>
            </Descriptions>
          )}
        </div>
      ),
    },
    {
      key: 'oscmd',
      label: <span><DesktopOutlined /> 执行命令</span>,
      children: (
        <div>
          <Alert
            type="warning"
            showIcon
            message="执行 OS 命令"
            description="通过设置 osCmd 选项并重启任务执行一次性命令。命令输出会出现在日志中。需要目标已可执行 os-shell（即堆叠查询或 xp_cmdshell 可用）。"
            style={{ marginBottom: 12 }}
          />
          <Form
            form={osCmdForm}
            layout="vertical"
            onFinish={(vals) => handleRunOSCmd(vals.cmd)}
          >
            <Form.Item
              name="cmd"
              label="命令"
              rules={[{ required: true, message: '请输入命令' }]}
            >
              <Input placeholder="whoami / id / uname -a" />
            </Form.Item>
            <Form.Item>
              <Button
                type="primary"
                htmlType="submit"
                icon={<RocketOutlined />}
                loading={runMutation.isPending}
                danger
              >
                执行（重置任务）
              </Button>
            </Form.Item>
          </Form>
        </div>
      ),
    },
    {
      key: 'actions',
      label: <span><BugOutlined /> 高级操作</span>,
      children: (
        <div>
          <Alert
            type="error"
            showIcon
            message="高级 OS 接管"
            description="os-shell 与 os-pwn 是交互式操作，实际反弹 shell 需在 sqlmap 命令行执行。此处按钮会设置对应选项并触发任务重启，但无法在 Web UI 中获得交互式 shell。"
            style={{ marginBottom: 12 }}
          />
          <Row gutter={12}>
            <Col span={8}>
              <Card
                size="small"
                hoverable
                onClick={() => handleTriggerOSAction('osShell')}
              >
                <div style={{ textAlign: 'center', padding: 12 }}>
                  <DesktopOutlined style={{ fontSize: 32, color: 'var(--skx-label-2)' }} />
                  <Title level={5} style={{ marginTop: 8, marginBottom: 0 }}>os-shell</Title>
                  <Text type="secondary" style={{ fontSize: 11 }}>交互式 OS Shell</Text>
                </div>
              </Card>
            </Col>
            <Col span={8}>
              <Card
                size="small"
                hoverable
                onClick={() => handleTriggerOSAction('osPwn')}
              >
                <div style={{ textAlign: 'center', padding: 12 }}>
                  <BugOutlined style={{ fontSize: 32, color: 'var(--skx-label-2)' }} />
                  <Title level={5} style={{ marginTop: 8, marginBottom: 0 }}>os-pwn</Title>
                  <Text type="secondary" style={{ fontSize: 11 }}>Meterpreter 反弹</Text>
                </div>
              </Card>
            </Col>
            <Col span={8}>
              <Card
                size="small"
                hoverable
                onClick={() => handleTriggerOSAction('privEsc')}
              >
                <div style={{ textAlign: 'center', padding: 12 }}>
                  <CrownOutlined style={{ fontSize: 32, color: 'var(--skx-label-2)' }} />
                  <Title level={5} style={{ marginTop: 8, marginBottom: 0 }}>priv-esc</Title>
                  <Text type="secondary" style={{ fontSize: 11 }}>权限提升</Text>
                </div>
              </Card>
            </Col>
          </Row>
        </div>
      ),
    },
    {
      key: 'reg',
      label: <span><WindowsOutlined /> 注册表</span>,
      children: (
        <div>
          {regRead === undefined ? (
            <Empty
              description="无注册表读取数据（需在 Windows 目标上启用 regRead 选项）"
              image={Empty.PRESENTED_IMAGE_SIMPLE}
              style={{ padding: 40 }}
            />
          ) : (
            <Card size="small">
              <pre className="skx-pre" style={{ maxHeight: 400 }}>
                {typeof regRead === 'string' ? regRead : JSON.stringify(regRead, null, 2)}
              </pre>
            </Card>
          )}
        </div>
      ),
    },
  ]

  return (
    <Tabs items={tabItems} size="small" />
  )
}
