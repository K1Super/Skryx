import React, { useMemo } from 'react'
import { Card, Form, Input, Select, Button, InputNumber, message, Row, Col, Tag, Radio, Space, Typography } from 'antd'
import { PlusOutlined, AimOutlined } from '@ant-design/icons'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { useMutation, useQuery } from '@tanstack/react-query'
import request from '../../utils/request'
import { useTemplateList } from '../../hooks/useTemplates'
import { formatDateTime } from '../../components/common'

const { TextArea } = Input
const { Option } = Select
const { Text } = Typography

const severityOptions = [
  { value: 'critical', label: '严重' },
  { value: 'high', label: '高危' },
  { value: 'medium', label: '中危' },
  { value: 'low', label: '低危' },
  { value: 'info', label: '信息' },
]

interface LoginStepForm {
  url?: string
  method?: string
  headers?: string
  body?: string
  extract_name?: string
  extract_regex?: string
}

interface LoginFormValue {
  success_status?: number
  success_contains?: string
  steps?: LoginStepForm[]
}

interface LoginStepPayload {
  url: string
  method: string
  headers?: Record<string, string>
  body?: string
  extract?: Array<{ name: string; regex: string }>
}

interface LoginPayload {
  success_status: number
  success_contains: string
  steps: LoginStepPayload[]
}

function parseHeaderJSON(text?: string): Record<string, string> | null {
  if (!text || !text.trim()) {
    return {}
  }
  try {
    const parsed = JSON.parse(text) as unknown
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return null
    }
    const headers: Record<string, string> = {}
    for (const [key, value] of Object.entries(parsed)) {
      if (typeof value !== 'string') {
        return null
      }
      headers[key] = value
    }
    return headers
  } catch {
    return null
  }
}

/** 把表单中的登录步骤转换为后端契约；返回 null 表示配置不合法。 */
function buildLoginPayload(value?: LoginFormValue): LoginPayload | undefined | null {
  const steps = (value?.steps || []).filter((step) => step?.url?.trim())
  if (steps.length === 0) {
    return undefined
  }
  const payloadSteps: LoginStepPayload[] = []
  for (const step of steps) {
    const headers = parseHeaderJSON(step.headers)
    if (headers === null) {
      return null
    }
    const extract: Array<{ name: string; regex: string }> = []
    const name = step.extract_name?.trim()
    const regex = step.extract_regex?.trim()
    if (name || regex) {
      if (!name || !regex) {
        return null
      }
      extract.push({ name, regex })
    }
    payloadSteps.push({
      url: step.url!.trim(),
      method: step.method || 'GET',
      headers: Object.keys(headers).length > 0 ? headers : undefined,
      body: step.body?.trim() || undefined,
      extract: extract.length > 0 ? extract : undefined,
    })
  }
  return {
    success_status: value?.success_status || 0,
    success_contains: value?.success_contains?.trim() || '',
    steps: payloadSteps,
  }
}

const CreateScanTask: React.FC = () => {
  const [form] = Form.useForm()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()

  // 模板中心通过 URL 传入模板键，表单初始化时保留选择结果。
  const initialKeys = useMemo(() => {
    const raw = searchParams.get('template_keys')
    if (!raw) {
      return []
    }
    return raw.split(',').map((key) => key.trim()).filter(Boolean)
  }, [searchParams])

  const facetsQuery = useTemplateList({ page: 1, pageSize: 1 })
  const customCount = facetsQuery.data?.facets.sources?.custom || 0
  const tagOptions = (facetsQuery.data?.facets.tags || []).map((tag) => ({
    value: tag.name,
    label: `${tag.name}（${tag.count}）`,
  }))

  const authorizationsQuery = useQuery({
    queryKey: ['authorizations', 'active'],
    queryFn: () => request.get('/authorizations', {
      params: { status: 'active', page: 1, pageSize: 200 },
    }) as Promise<{ data: Array<{ id: string; asset_value?: string; not_after: string }> }>,
  })
  const activeAuthorizations = authorizationsQuery.data?.data || []

  const startScanMutation = useMutation({
    mutationFn: (values: any) => request.post('/scan/start', {
      target: values.target,
      name: values.name,
      targetType: values.targetType,
      authzId: values.authzId,
      scope: values.scope,
      excludePaths: values.excludePaths,
      concurrency: values.concurrency,
      maxDepth: values.maxDepth,
      timeout: values.timeout,
      templateSet: values.templateSet,
      templateKeys: values.templateSet === 'selected' ? (values.templateKeys || []) : [],
      tags: values.tags || [],
      severities: values.severities || [],
      cookies: values.cookies,
      headers: values.headers,
      login: values.loginPayload,
    }) as Promise<any>,
    onSuccess: (resp) => {
      if (resp?.taskId) {
        message.success('扫描任务已启动！')
        navigate('/offense/campaigns?status=active')
      } else if (resp?.error) {
        message.error(resp.error)
      } else {
        message.success('扫描任务已提交')
        navigate('/offense/campaigns?status=active')
      }
    },
    onError: () => {
      message.error('创建失败，请检查扫描引擎是否运行')
    },
  })

  const onFinish = (values: any) => {
    if (!values.authzId) {
      message.warning('请选择授权记录')
      return
    }
    if (values.templateSet === 'official' && !(values.tags?.length) && !(values.severities?.length)) {
      message.warning('官方模板库需至少选择一个标签或严重级别')
      return
    }
    if (values.templateSet === 'selected' && !(values.templateKeys?.length)) {
      message.warning('请先在模板中心选择模板')
      return
    }
    const loginPayload = buildLoginPayload(values.login)
    if (loginPayload === null) {
      message.warning('登录流程配置不合法，请检查请求头 JSON、提取变量名与正则是否成对')
      return
    }
    startScanMutation.mutate({ ...values, loginPayload })
  }

  return (
    <div>
      <Card style={{ marginBottom: 16 }}>
        <Form
          form={form}
          layout="vertical"
          onFinish={onFinish}
          initialValues={{
            targetType: 'web',
            concurrency: 500,
            maxDepth: 5,
            timeout: 10,
            templateSet: initialKeys.length > 0 ? 'selected' : 'official',
            templateKeys: initialKeys,
            tags: [],
            severities: ['critical', 'high'],
          }}
        >
          {/* 基本信息 */}
          <Row gutter={24}>
            <Col xs={24} md={12}>
              <Form.Item
                label="任务名称"
                name="name"
                rules={[{ required: true, message: '请输入任务名称' }]}
              >
                <Input placeholder="请输入任务名称" prefix={<AimOutlined />} />
              </Form.Item>
            </Col>
            <Col xs={24} md={12}>
              <Form.Item
                label="目标类型"
                name="targetType"
                rules={[{ required: true, message: '请选择目标类型' }]}
              >
                <Select>
                  <Option value="web">Web应用</Option>
                  <Option value="api">API接口</Option>
                  <Option value="host">主机/端口</Option>
                </Select>
              </Form.Item>
            </Col>
          </Row>

          {/* 目标地址 */}
          <Form.Item
            label="目标URL或IP"
            name="target"
            rules={[{ required: true, message: '请输入扫描目标' }]}
          >
            <TextArea
              rows={3}
              placeholder={
                '支持多个目标（每行一个）：\n' +
                'https://example.com\n' +
                'http://192.168.1.100\n' +
                '10.0.0.5'
              }
            />
          </Form.Item>

          <Form.Item
            label="授权记录"
            name="authzId"
            rules={[{ required: true, message: '请选择授权记录' }]}
            extra={activeAuthorizations.length === 0 ? <Text type="danger">暂无有效授权，请先在资产与授权页创建</Text> : undefined}
          >
            <Select
              disabled={activeAuthorizations.length === 0}
              options={activeAuthorizations.map((authorization) => ({
                value: authorization.id,
                label: `${authorization.asset_value || authorization.id} · 到期 ${formatDateTime(authorization.not_after)}`,
              }))}
            />
          </Form.Item>

          {/* 扫描范围 */}
          <Row gutter={24}>
            <Col xs={24} md={12}>
              <Form.Item label="包含路径" name="scope" extra="仅扫描匹配前缀的已发现 URL；入口目标始终扫描">
                <Select mode="tags" placeholder="例如 /range 或 /api" />
              </Form.Item>
            </Col>
            <Col xs={24} md={12}>
              <Form.Item label="排除路径" name="excludePaths" extra="排除优先于包含，匹配前缀及其子路径">
                <Select mode="tags" placeholder="例如 /logout 或 /static" />
              </Form.Item>
            </Col>
          </Row>

          {/* 模板与检测范围 */}
          <Card size="small" title="模板与检测范围" style={{ marginBottom: 16 }}>
            <Form.Item
              name="templateSet"
              label="模板来源"
              extra="自定义模板需在 scanner-engine/templates/custom 放入 Nuclei 模板；官方模板库仅执行 HTTP 模板，默认使用严重与高危级别，可再配合标签缩小范围"
            >
              <Radio.Group>
                <Radio value="custom" disabled={customCount === 0}>
                  自定义模板{customCount > 0 ? `（${customCount}）` : '（暂无）'}
                </Radio>
                <Radio value="official">官方模板库</Radio>
                {initialKeys.length > 0 && (
                  <Radio value="selected">模板中心已选（{initialKeys.length}）</Radio>
                )}
              </Radio.Group>
            </Form.Item>

            <Form.Item
              noStyle
              shouldUpdate={(prev, next) => prev.templateSet !== next.templateSet}
            >
              {({ getFieldValue, setFieldsValue }) => {
                if (getFieldValue('templateSet') === 'selected') {
                  const keys: string[] = getFieldValue('templateKeys') || []
                  return (
                    <Form.Item label={`已选模板（${keys.length}）`}>
                      <Space wrap>
                        {keys.slice(0, 8).map((key) => (
                          <Tag key={key}>{key}</Tag>
                        ))}
                        {keys.length > 8 && (
                          <Text type="secondary">等 {keys.length} 个模板</Text>
                        )}
                        <Button
                          size="small"
                          onClick={() => setFieldsValue({ templateSet: 'official', templateKeys: [], severities: ['critical', 'high'] })}
                        >
                          清除已选模板
                        </Button>
                      </Space>
                    </Form.Item>
                  )
                }
                const official = getFieldValue('templateSet') === 'official'
                return (
                  <Row gutter={24}>
                    <Col xs={24} md={12}>
                      <Form.Item
                        label={official ? '标签（必填其一）' : '标签过滤（可选）'}
                        name="tags"
                        extra={official ? '例如 sqli、xss、cve、exposure，多个标签为任一匹配' : undefined}
                      >
                        <Select
                          mode="tags"
                          options={tagOptions}
                          placeholder="选择或输入 nuclei 标签"
                        />
                      </Form.Item>
                    </Col>
                    <Col xs={24} md={12}>
                      <Form.Item
                        label={official ? '严重级别（必填其一）' : '严重级别过滤（可选）'}
                        name="severities"
                      >
                        <Select
                          mode="multiple"
                          options={severityOptions}
                          placeholder="不限制时扫描全部级别"
                        />
                      </Form.Item>
                    </Col>
                  </Row>
                )
              }}
            </Form.Item>
          </Card>

          {/* 扫描配置 */}
          <Card size="small" title="高级配置" style={{ marginBottom: 16 }}>
            <Row gutter={24}>
              <Col xs={24} md={8}>
                <Form.Item label="并发数" name="concurrency" extra="同时作用于 katana 爬取与 nuclei 检测">
                  <InputNumber min={1} max={2000} style={{ width: '100%' }} />
                </Form.Item>
              </Col>
              <Col xs={24} md={8}>
                <Form.Item label="最大深度" name="maxDepth">
                  <InputNumber min={1} max={20} style={{ width: '100%' }} />
                </Form.Item>
              </Col>
              <Col xs={24} md={8}>
                <Form.Item label="超时时间(秒)" name="timeout">
                  <InputNumber min={5} max={60} style={{ width: '100%' }} />
                </Form.Item>
              </Col>
            </Row>
          </Card>

          {/* 认证信息 */}
          <Card size="small" title="认证与自定义头" style={{ marginBottom: 16 }}>
            <Form.Item label="登录Cookie" name="cookies">
              <TextArea rows={2} placeholder='session=abc123; token=xyz789' />
            </Form.Item>
            <Form.Item label="自定义请求头" name="headers">
              <TextArea rows={2} placeholder='{"X-Custom-Header": "value"}' />
            </Form.Item>
          </Card>

          {/* 登录流程 */}
          <Card size="small" title="登录流程（可选）" style={{ marginBottom: 24 }}>
            <Text type="secondary" style={{ display: 'block', marginBottom: 12 }}>
              按顺序执行登录步骤，步骤间自动共享 Cookie；提取变量用 {'{{name}}'} 在后续步骤引用
            </Text>
            <Row gutter={24}>
              <Col xs={24} md={12}>
                <Form.Item label="成功状态码" name={['login', 'success_status']} extra="留空时最终状态码小于 400 即视为成功">
                  <InputNumber min={100} max={599} style={{ width: '100%' }} placeholder="例如 200" />
                </Form.Item>
              </Col>
              <Col xs={24} md={12}>
                <Form.Item label="成功标识" name={['login', 'success_contains']} extra="最终响应正文需包含该文本">
                  <Input placeholder="例如 Dashboard" />
                </Form.Item>
              </Col>
            </Row>

            <Form.List name={['login', 'steps']}>
              {(fields, { add, remove }) => (
                <Space direction="vertical" size={12} style={{ width: '100%' }}>
                  {fields.map((field, index) => (
                    <Card
                      key={field.key}
                      size="small"
                      title={`步骤 ${index + 1}`}
                      extra={(
                        <Button type="link" danger size="small" onClick={() => remove(field.name)}>
                          移除
                        </Button>
                      )}
                    >
                      <Row gutter={24}>
                        <Col xs={24} md={16}>
                          <Form.Item
                            label="URL"
                            name={[field.name, 'url']}
                            rules={[{ required: true, message: '请输入登录 URL' }]}
                          >
                            <Input placeholder="/login" />
                          </Form.Item>
                        </Col>
                        <Col xs={24} md={8}>
                          <Form.Item label="方法" name={[field.name, 'method']} initialValue="GET">
                            <Select options={[{ value: 'GET', label: 'GET' }, { value: 'POST', label: 'POST' }]} />
                          </Form.Item>
                        </Col>
                      </Row>
                      <Row gutter={24}>
                        <Col xs={24} md={12}>
                          <Form.Item label="提取变量名" name={[field.name, 'extract_name']}>
                            <Input placeholder="csrf" />
                          </Form.Item>
                        </Col>
                        <Col xs={24} md={12}>
                          <Form.Item label="提取正则" name={[field.name, 'extract_regex']} extra="取第一个捕获组">
                            <Input placeholder={'name="csrf" value="([^"]+)"'} />
                          </Form.Item>
                        </Col>
                      </Row>
                      <Form.Item label="请求头（JSON）" name={[field.name, 'headers']}>
                        <TextArea rows={2} placeholder='{"X-CSRF-Token": "{{csrf}}"}' />
                      </Form.Item>
                      <Form.Item label="请求正文" name={[field.name, 'body']} extra="仅 POST 使用">
                        <TextArea rows={2} placeholder="username=admin&password=***&csrf={{csrf}}" />
                      </Form.Item>
                    </Card>
                  ))}
                  <Button type="dashed" block icon={<PlusOutlined />} onClick={() => add({ method: 'GET' })}>
                    添加登录步骤
                  </Button>
                </Space>
              )}
            </Form.List>
          </Card>

          {/* 操作按钮 */}
          <Form.Item>
            <Button type="primary" htmlType="submit" loading={startScanMutation.isPending} icon={<PlusOutlined />} size="large">
              创建并启动扫描
            </Button>
            <Button style={{ marginLeft: 12 }} onClick={() => form.resetFields()}>
              重置表单
            </Button>
          </Form.Item>
        </Form>
      </Card>

      {/* 扫描流程说明 */}
      <Card title="扫描流程">
        <Row gutter={[16, 16]}>
          {[
            { no: '01', title: '信息收集', desc: '端口探测、服务指纹识别、CMS 识别' },
            { no: '02', title: '爬虫抓取', desc: '全站 URL 发现、参数提取、表单识别' },
            { no: '03', title: '漏洞检测', desc: '执行漏洞模板、误报过滤、证据提取' },
            { no: '04', title: '结果输出', desc: '漏洞聚合、风险评级、报告生成' },
          ].map((step) => (
            <Col xs={24} sm={12} lg={6} key={step.no}>
              <div style={{ borderTop: '1px solid var(--skx-separator)', paddingTop: 12 }}>
                <div className="skx-caption-sm skx-num">{step.no}</div>
                <div className="skx-section-title" style={{ marginTop: 4 }}>{step.title}</div>
                <p className="skx-caption" style={{ margin: '4px 0 0' }}>{step.desc}</p>
              </div>
            </Col>
          ))}
        </Row>
      </Card>
    </div>
  )
}

export default CreateScanTask
