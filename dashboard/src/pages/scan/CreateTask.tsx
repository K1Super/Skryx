import React, { useMemo } from 'react'
import { Card, Form, Input, Select, Button, InputNumber, message, Row, Col, Tag, Radio, Space, Typography } from 'antd'
import { PlusOutlined, AimOutlined } from '@ant-design/icons'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { useMutation } from '@tanstack/react-query'
import request from '../../utils/request'
import { useTemplateList } from '../../hooks/useTemplates'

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

  const startScanMutation = useMutation({
    mutationFn: (values: any) => request.post('/scan/start', {
      target: values.target,
      name: values.name,
      targetType: values.targetType,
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
    }) as Promise<any>,
    onSuccess: (resp) => {
      if (resp?.taskId) {
        message.success('扫描任务已启动！')
        navigate('/scan/list?status=active')
      } else if (resp?.error) {
        message.error(resp.error)
      } else {
        message.success('扫描任务已提交')
        navigate('/scan/list?status=active')
      }
    },
    onError: () => {
      message.error('创建失败，请检查扫描引擎是否运行')
    },
  })

  const onFinish = (values: any) => {
    if (values.templateSet === 'official' && !(values.tags?.length) && !(values.severities?.length)) {
      message.warning('官方模板库需至少选择一个标签或严重级别')
      return
    }
    if (values.templateSet === 'selected' && !(values.templateKeys?.length)) {
      message.warning('请先在模板中心选择模板')
      return
    }
    startScanMutation.mutate(values)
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
          <Card size="small" title="认证与自定义头" style={{ marginBottom: 24 }}>
            <Form.Item label="登录Cookie" name="cookies">
              <TextArea rows={2} placeholder='session=abc123; token=xyz789' />
            </Form.Item>
            <Form.Item label="自定义请求头" name="headers">
              <TextArea rows={2} placeholder='{"X-Custom-Header": "value"}' />
            </Form.Item>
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
