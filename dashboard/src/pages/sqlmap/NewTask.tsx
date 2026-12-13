/**
 * NewTask - 新建 SQL 注入任务
 *
 * 顶部便捷测试区：
 *   - 快速测试卡片：仅需输入 URL，一键启动（使用快速检测预设）
 *   - 4 个预设模板按钮：快速检测/深度扫描/全功能枚举/Union 专用
 *
 * 完整表单：
 *   14 个选项分组完整呈现（取自 lib/core/optiondict.py optDict）：
 *   Target, Request, Optimization, Injection, Detection, Techniques,
 *   Fingerprint, Enumeration, Brute, User-defined function, File system,
 *   Takeover, Windows, General, Miscellaneous
 *
 * 表单值通过 OptionGroup 组件根据 datatype 自动绑定。
 * 提交时序列化为 sqlmapapi 选项 map，调用 /api/sqlmap/quick-start。
 */

import React, { useState, useEffect, useMemo } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import {
  Form, Button, Collapse, Card, Space, message, Tooltip, Tag, Alert, Input,
  Typography,
} from 'antd'
import {
  RocketOutlined, ReloadOutlined, SaveOutlined, CodeOutlined,
  AimOutlined, GlobalOutlined, ThunderboltOutlined, SearchOutlined,
  FileTextOutlined, BugOutlined, DatabaseOutlined, FolderOpenOutlined,
  DesktopOutlined, SettingOutlined, ToolOutlined, InfoCircleOutlined,
  AppstoreOutlined, PlayCircleOutlined, ExperimentOutlined,
  RadarChartOutlined, ThunderboltFilled,
} from '@ant-design/icons'
import request from '../../utils/request'
import { useNavigate } from 'react-router-dom'
import OptionGroup from './components/OptionGroup'
import {
  OptionGroup as OptionGroupType,
  SQLMAP_API,
  DEFAULT_OPTIONS,
  PRESET_TEMPLATES,
  PresetTemplate,
} from './constants'

const { Text } = Typography

const GROUP_ICON_STYLE = { color: 'var(--skx-label-2)' }

// 分组图标映射
const GROUP_ICONS: Record<string, React.ReactNode> = {
  'Target': <AimOutlined style={GROUP_ICON_STYLE} />,
  'Request': <GlobalOutlined style={GROUP_ICON_STYLE} />,
  'Optimization': <ThunderboltOutlined style={GROUP_ICON_STYLE} />,
  'Injection': <BugOutlined style={GROUP_ICON_STYLE} />,
  'Detection': <SearchOutlined style={GROUP_ICON_STYLE} />,
  'Techniques': <CodeOutlined style={GROUP_ICON_STYLE} />,
  'Fingerprint': <InfoCircleOutlined style={GROUP_ICON_STYLE} />,
  'Enumeration': <DatabaseOutlined style={GROUP_ICON_STYLE} />,
  'Brute': <AppstoreOutlined style={GROUP_ICON_STYLE} />,
  'User-defined function': <ToolOutlined style={GROUP_ICON_STYLE} />,
  'File system': <FolderOpenOutlined style={GROUP_ICON_STYLE} />,
  'Takeover': <DesktopOutlined style={GROUP_ICON_STYLE} />,
  'Windows': <SettingOutlined style={GROUP_ICON_STYLE} />,
  'General': <SettingOutlined style={GROUP_ICON_STYLE} />,
  'Miscellaneous': <ToolOutlined style={GROUP_ICON_STYLE} />,
}

// 预设模板图标映射
const PRESET_ICONS: Record<string, React.ReactNode> = {
  'thunderbolt': <ThunderboltFilled />,
  'radar': <RadarChartOutlined />,
  'database': <DatabaseOutlined />,
  'union': <ExperimentOutlined />,
}

// 默认展开的关键分组（其他折叠）
const DEFAULT_ACTIVE_GROUPS = ['Target', 'Request', 'Injection', 'Detection', 'Enumeration']

interface NewTaskProps {
  onTaskCreated?: (taskId: string) => void
}

const NewTask: React.FC<NewTaskProps> = ({ onTaskCreated }) => {
  const [form] = Form.useForm()
  const navigate = useNavigate()
  const [quickUrl, setQuickUrl] = useState('')

  // 加载选项分组元数据
  const optionsQuery = useQuery({
    queryKey: ['sqlmap-options'],
    queryFn: () => request.get(SQLMAP_API.OPTIONS) as Promise<{ groups?: OptionGroupType[] }>,
  })
  const groups = useMemo(() => optionsQuery.data?.groups || [], [optionsQuery.data])
  const loadingMeta = optionsQuery.isLoading

  useEffect(() => {
    if (optionsQuery.error) {
      message.error('加载选项元数据失败')
    }
  }, [optionsQuery.error])

  // 提交任务（快速测试 / 完整表单共用）
  const quickStartMutation = useMutation({
    mutationFn: ({ opts }: { opts: Record<string, unknown>; mode: 'quick' | 'full' }) =>
      request.post(SQLMAP_API.QUICK_START, { options: opts }) as Promise<any>,
  })
  const quickSubmitting = quickStartMutation.isPending && quickStartMutation.variables?.mode === 'quick'
  const submitting = quickStartMutation.isPending && quickStartMutation.variables?.mode === 'full'

  // 设置默认值
  useEffect(() => {
    if (groups.length > 0) {
      form.setFieldsValue(DEFAULT_OPTIONS)
    }
  }, [groups, form])

  // 序列化表单值为 sqlmapapi 选项
  const serializeOptions = (values: Record<string, unknown>): Record<string, unknown> => {
    const opts: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(values)) {
      if (v === undefined || v === null || v === '') continue
      if (Array.isArray(v)) {
        if (v.length === 0) continue
        // technique 是字符数组 → 拼接为 "BEUSTQ"
        if (k === 'technique') {
          opts[k] = v.join('')
        } else {
          opts[k] = v.join(',')
        }
        continue
      }
      if (typeof v === 'boolean') {
        if (v) opts[k] = true
        continue
      }
      opts[k] = v
    }
    return opts
  }

  // 通用提交：调用 quick-start API，成功后跳转任务详情
  const submitQuickStart = async (opts: Record<string, unknown>, mode: 'quick' | 'full') => {
    try {
      const resp = await quickStartMutation.mutateAsync({ opts, mode })
      if (resp?.success && resp.taskid) {
        message.success(`任务已创建: ${resp.taskid}`)
        onTaskCreated?.(resp.taskid)
        navigate(`/sqlmap/tasks/${resp.taskid}`)
      } else {
        message.error(resp?.message || '任务创建失败')
      }
    } catch (e: any) {
      message.error(e?.message || '提交失败')
    }
  }

  // 快速测试：仅需 URL，使用快速检测预设
  const handleQuickTest = async () => {
    if (!quickUrl.trim()) {
      message.warning('请输入目标 URL')
      return
    }
    let url = quickUrl.trim()
    if (!/^https?:\/\//i.test(url)) {
      url = 'http://' + url
    }
    const opts = { ...PRESET_TEMPLATES[0].options, url }
    await submitQuickStart(opts, 'quick')
  }

  // 应用预设模板：将模板选项加载到表单
  const handleApplyPreset = (template: PresetTemplate) => {
    const opts = { ...template.options }
    // 保留用户已输入的 URL，避免模板覆盖
    const currentUrl = form.getFieldValue('url')
    if (currentUrl) opts.url = currentUrl
    form.setFieldsValue(opts)
    message.success(`已应用预设：${template.name}`)
  }

  // 完整表单提交
  const handleSubmit = async () => {
    try {
      const values = await form.validateFields()
      const opts = serializeOptions(values)

      // 至少需要一个目标
      const hasTarget = ['url', 'direct', 'logFile', 'bulkFile', 'requestFile', 'googleDork', 'configFile', 'openApiFile'].some(
        (k) => opts[k] !== undefined && opts[k] !== ''
      )
      if (!hasTarget) {
        message.error('请至少填写一个目标（URL / Direct / 请求文件等）')
        return
      }

      await submitQuickStart(opts, 'full')
    } catch (e: any) {
      if (e?.errorFields) {
        message.error('表单校验失败，请检查必填项')
      }
    }
  }

  const handleReset = () => {
    form.resetFields()
    form.setFieldsValue(DEFAULT_OPTIONS)
    message.info('表单已重置')
  }

  const handleSaveTemplate = () => {
    const values = form.getFieldsValue()
    const opts = serializeOptions(values)
    const id = `sqlmap-tpl-${Date.now()}`
    localStorage.setItem(id, JSON.stringify(opts))
    message.success(`模板已保存（ID: ${id}）`)
  }

  // 显示当前生成的 JSON 预览
  const [previewVisible, setPreviewVisible] = useState(false)
  const [previewOptions, setPreviewOptions] = useState<Record<string, unknown>>({})
  const handlePreview = async () => {
    try {
      const values = await form.validateFields()
      setPreviewOptions(serializeOptions(values))
      setPreviewVisible(true)
    } catch {
      // 校验失败时仍展示当前值
      const values = form.getFieldsValue()
      setPreviewOptions(serializeOptions(values))
      setPreviewVisible(true)
    }
  }

  const collapseItems = useMemo(() => {
    return groups.map((group) => ({
      key: group.name,
      label: (
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
          {GROUP_ICONS[group.name] || <SettingOutlined />}
          <span style={{ fontWeight: 600 }}>{group.cn_name}</span>
          <Tag style={{ fontSize: 10, margin: 0 }}>{group.name}</Tag>
          <Tag color="default" style={{ fontSize: 10, margin: 0 }}>
            {group.options.length} 项
          </Tag>
        </span>
      ),
      children: <OptionGroup group={group} form={form} />,
      forceRender: true, // 即使折叠也渲染，保留表单状态
    }))
  }, [groups, form])

  if (loadingMeta) {
    return (
      <Card loading>
        <div style={{ height: 200 }} />
      </Card>
    )
  }

  return (
    <div>
      {/* ========== 顶部：快速测试卡片 + 预设模板 ========== */}
      <Card style={{ marginBottom: 16 }} styles={{ body: { padding: 20 } }}>
        {/* 快速测试 - 单 URL 一键启动 */}
        <div style={{ marginBottom: 20 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 12 }}>
            <ThunderboltOutlined style={{ color: 'var(--skx-label-2)', fontSize: 18 }} />
            <span style={{ fontSize: 16, fontWeight: 600, color: 'var(--skx-label)' }}>
              快速测试
            </span>
            <Tag style={{ marginLeft: 4 }}>一键启动</Tag>
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <Input
              placeholder="输入目标 URL，例如 http://target.com/page?id=1"
              value={quickUrl}
              onChange={(e) => setQuickUrl(e.target.value)}
              onPressEnter={handleQuickTest}
              size="large"
              style={{ flex: 1, minWidth: 320 }}
              prefix={<AimOutlined style={{ color: 'var(--skx-label-2)' }} />}
            />
            <Button
              type="primary"
              size="large"
              icon={<PlayCircleOutlined />}
              loading={quickSubmitting}
              onClick={handleQuickTest}
              style={{ minWidth: 140 }}
            >
              立即测试
            </Button>
          </div>
          <Text type="secondary" style={{ fontSize: 12, marginTop: 8, display: 'block' }}>
            仅需 URL，自动使用「快速检测」预设（level=1/risk=1，BEUSTQ 全技术，自动提取 banner/user/db）
          </Text>
        </div>

        {/* 预设模板 - 4 个常用配置一键应用 */}
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 12 }}>
            <AppstoreOutlined style={{ color: 'var(--skx-label-2)', fontSize: 16 }} />
            <span style={{ fontSize: 14, fontWeight: 600 }}>预设模板</span>
            <Text type="secondary" style={{ fontSize: 12 }}>点击应用到下方完整表单</Text>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 8 }}>
            {PRESET_TEMPLATES.map((tpl) => (
              <Tooltip key={tpl.key} title={tpl.description} placement="top">
                <Card
                  size="small"
                  hoverable
                  onClick={() => handleApplyPreset(tpl)}
                  style={{ cursor: 'pointer' }}
                  styles={{ body: { padding: '10px 12px' } }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span style={{ color: 'var(--skx-label-2)', fontSize: 16 }}>
                      {PRESET_ICONS[tpl.icon] || <ThunderboltOutlined />}
                    </span>
                    <span style={{ fontWeight: 600, fontSize: 13 }}>{tpl.name}</span>
                  </div>
                  <Text type="secondary" style={{ fontSize: 11, display: 'block', marginTop: 4, lineHeight: 1.4 }}>
                    {tpl.description}
                  </Text>
                </Card>
              </Tooltip>
            ))}
          </div>
        </div>
      </Card>

      {/* ========== 完整表单 ========== */}
      <Alert
        type="info"
        showIcon
        message="完整 SQLMap 选项配置"
        description="共 15 个分组（Target/Miscellaneous 等）、150+ 选项。每个分组独立折叠，按需展开。提交后自动调用 sqlmapapi 启动扫描。"
        style={{ marginBottom: 16 }}
      />

      <Form form={form} layout="vertical" preserve>
        <Collapse
          defaultActiveKey={DEFAULT_ACTIVE_GROUPS}
          items={collapseItems}
        />
      </Form>

      {/* 操作栏 */}
      <Card
        className="skx-sticky-bar"
        style={{
          marginTop: 16,
          position: 'sticky',
          bottom: 0,
          zIndex: 10,
        }}
        styles={{ body: { padding: 12 } }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
          <Space>
            <Tooltip title="预览将要提交给 sqlmapapi 的 JSON 选项">
              <Button icon={<CodeOutlined />} onClick={handlePreview}>
                预览 JSON
              </Button>
            </Tooltip>
            <Tooltip title="保存当前表单为模板（本地）">
              <Button icon={<SaveOutlined />} onClick={handleSaveTemplate}>
                存为模板
              </Button>
            </Tooltip>
          </Space>
          <Space>
            <Button icon={<ReloadOutlined />} onClick={handleReset} disabled={submitting}>
              重置
            </Button>
            <Button
              type="primary"
              size="large"
              icon={<RocketOutlined />}
              loading={submitting}
              onClick={handleSubmit}
            >
              创建并启动
            </Button>
          </Space>
        </div>
      </Card>

      {/* JSON 预览浮层 */}
      {previewVisible && (
        <Card
          title="提交选项 JSON 预览"
          style={{
            position: 'fixed',
            bottom: 80,
            right: 24,
            width: 480,
            maxHeight: '60vh',
            overflow: 'auto',
            zIndex: 100,
          }}
          extra={<Button size="small" onClick={() => setPreviewVisible(false)}>关闭</Button>}
        >
          <Input.TextArea
            value={JSON.stringify(previewOptions, null, 2)}
            autoSize={{ minRows: 8, maxRows: 20 }}
            readOnly
            style={{ fontFamily: 'var(--skx-font-mono)', fontSize: 12 }}
          />
        </Card>
      )}
    </div>
  )
}

export default NewTask
