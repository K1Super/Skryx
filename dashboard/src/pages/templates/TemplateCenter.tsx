import React, { useState } from 'react'
import {
  Alert, Button, Card, Descriptions, Drawer, Empty, Input, Select, Space, Tag, Typography, message,
} from 'antd'
import { ReloadOutlined } from '@ant-design/icons'
import { useNavigate } from 'react-router-dom'
import { SkxTable, SeverityTag, getSeverityColor } from '../../components/common'
import PageActions from '../../components/PageActions'
import { useTemplateList, type TemplateItem } from '../../hooks/useTemplates'

const { Text } = Typography

const severityOptions = [
  { value: 'critical', label: '严重' },
  { value: 'high', label: '高危' },
  { value: 'medium', label: '中危' },
  { value: 'low', label: '低危' },
  { value: 'info', label: '信息' },
]

const sourceOptions = [
  { value: 'official', label: '官方模板库' },
  { value: 'custom', label: '自定义模板' },
]

const severityOrder = ['critical', 'high', 'medium', 'low', 'info']

/** 模板中心：检索官方与自定义模板，可携带选择结果创建扫描任务。 */
const TemplateCenter: React.FC = () => {
  const navigate = useNavigate()
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [source, setSource] = useState<string | undefined>('official')
  const [type, setType] = useState<string | undefined>(undefined)
  const [severities, setSeverities] = useState<string[]>([])
  const [tags, setTags] = useState<string[]>([])
  const [search, setSearch] = useState('')
  const [selectedKeys, setSelectedKeys] = useState<React.Key[]>([])
  const [detail, setDetail] = useState<TemplateItem | null>(null)

  const query = useTemplateList({ source, type, search, severity: severities, tags, page, pageSize })
  const facets = query.data?.facets
  const rows = query.data?.data || []
  const total = query.data?.total || 0
  const loading = query.isFetching && !query.data
  const error = query.error as Error | null

  const typeOptions = Object.entries(facets?.types || {})
    .sort((left, right) => right[1] - left[1])
    .map(([value, count]) => ({ value, label: `${value}（${count}）` }))

  const tagOptions = (facets?.tags || []).map((tag) => ({
    value: tag.name,
    label: `${tag.name}（${tag.count}）`,
  }))

  const resetPage = () => setPage(1)

  const handleSelectionChange = (keys: React.Key[]) => {
    if (keys.length > 200) {
      message.warning('单次最多选择 200 个模板')
      return
    }
    setSelectedKeys(keys)
  }

  const scanWithKeys = (keys: React.Key[]) => {
    if (keys.length === 0) {
      return
    }
    const encoded = keys.map((key) => encodeURIComponent(String(key))).join(',')
    navigate(`/offense/campaigns/new?template_keys=${encoded}`)
  }

  const columns = [
    {
      title: '模板',
      dataIndex: 'name',
      key: 'name',
      width: 330,
      align: 'left' as const,
      render: (_: string, row: TemplateItem) => (
        <div style={{ lineHeight: 1.4, textAlign: 'left' }}>
          <a
            onClick={() => setDetail(row)}
            style={{ color: 'var(--skx-label)', fontWeight: 500, fontSize: 13, cursor: 'pointer' }}
          >
            {row.name}
          </a>
          <div style={{ color: 'var(--skx-label-2)', fontSize: 12 }}>{row.id}</div>
        </div>
      ),
    },
    {
      title: '来源',
      dataIndex: 'source',
      key: 'source',
      width: 90,
      render: (value: string) => (
        <Text type="secondary" style={{ fontSize: 13 }}>{value === 'custom' ? '自定义' : '官方'}</Text>
      ),
    },
    {
      title: '类型',
      dataIndex: 'type',
      key: 'type',
      width: 90,
      render: (value: string) => <Text style={{ fontSize: 13 }}>{value}</Text>,
    },
    {
      title: '严重性',
      dataIndex: 'severity',
      key: 'severity',
      width: 100,
      render: (value: string) => <SeverityTag severity={value} />,
    },
    {
      title: '标签',
      dataIndex: 'tags',
      key: 'tags',
      width: 280,
      render: (value: string[]) => (
        <Space size={4} wrap>
          {(value || []).slice(0, 3).map((tag) => (
            <Tag key={tag} bordered style={{ marginInlineEnd: 0, fontSize: 12 }}>{tag}</Tag>
          ))}
          {(value || []).length > 3 && (
            <Text type="secondary" style={{ fontSize: 12 }}>+{value.length - 3}</Text>
          )}
        </Space>
      ),
    },
    {
      title: 'CVSS',
      dataIndex: 'cvss',
      key: 'cvss',
      width: 80,
      render: (value: number) => <Text style={{ fontSize: 13 }}>{value > 0 ? value.toFixed(1) : '-'}</Text>,
    },
    {
      title: '作者',
      dataIndex: 'author',
      key: 'author',
      width: 150,
      ellipsis: true,
      render: (value: string) => <Text style={{ fontSize: 13 }}>{value || '-'}</Text>,
    },
    {
      title: '操作',
      key: 'action',
      width: 150,
      fixed: 'right' as const,
      render: (_: unknown, row: TemplateItem) => (
        <Space size={4}>
          <Button type="link" size="small" onClick={() => setDetail(row)}>详情</Button>
          <Button
            type="link"
            size="small"
            disabled={row.type !== 'http'}
            title={row.type !== 'http' ? '仅 HTTP 模板可用于扫描' : undefined}
            onClick={() => scanWithKeys([row.key])}
          >
            用于扫描
          </Button>
        </Space>
      ),
    },
  ]

  return (
    <>
      <PageActions>
        <Button icon={<ReloadOutlined />} onClick={() => query.refetch()} loading={query.isFetching}>
          刷新
        </Button>
        <Button
          type="primary"
          disabled={selectedKeys.length === 0}
          onClick={() => scanWithKeys(selectedKeys)}
        >
          使用所选模板扫描
        </Button>
      </PageActions>

      <Card>
        {error && (
          <Alert
            type="error"
            showIcon
            message="扫描引擎连接失败"
            description={`${error.message}。请确认扫描引擎服务（端口 8082）已启动。`}
            style={{ marginBottom: 16 }}
          />
        )}

        <div className="skx-metrics">
          <div className="skx-metric">
            <div className="skx-metric-label">模板总数</div>
            <div className="skx-metric-value">{facets?.total ?? 0}</div>
          </div>
          {severityOrder.map((severity) => (
            <div className="skx-metric" key={severity}>
              <div className="skx-metric-label">
                {severityOptions.find((item) => item.value === severity)?.label}
              </div>
              <div className="skx-metric-value" style={{ color: getSeverityColor(severity) }}>
                {facets?.severities?.[severity] ?? 0}
              </div>
            </div>
          ))}
        </div>

        <Space wrap style={{ marginBottom: 16 }}>
          <Input.Search
            allowClear
            placeholder="搜索名称、ID、标签、描述"
            style={{ width: 280 }}
            onSearch={(value) => {
              setSearch(value.trim())
              resetPage()
            }}
          />
          <Select
            allowClear
            placeholder="全部来源"
            style={{ width: 140 }}
            value={source || undefined}
            options={sourceOptions}
            onChange={(value) => {
              setSource(value as string | undefined)
              setType(undefined)
              resetPage()
            }}
          />
          <Select
            allowClear
            placeholder="模板类型"
            style={{ width: 160 }}
            value={type}
            options={typeOptions}
            onChange={(value) => {
              setType(value)
              resetPage()
            }}
          />
          <Select
            mode="multiple"
            allowClear
            placeholder="严重级别"
            style={{ minWidth: 200 }}
            maxTagCount="responsive"
            value={severities}
            options={severityOptions}
            onChange={(value) => {
              setSeverities(value)
              resetPage()
            }}
          />
          <Select
            mode="multiple"
            allowClear
            placeholder="标签"
            style={{ minWidth: 240 }}
            maxTagCount="responsive"
            value={tags}
            options={tagOptions}
            onChange={(value) => {
              setTags(value)
              resetPage()
            }}
          />
        </Space>

        {!loading && rows.length === 0 && !error ? (
          <Empty description="没有匹配的模板" image={Empty.PRESENTED_IMAGE_SIMPLE} />
        ) : (
          <SkxTable
            dataSource={rows}
            columns={columns}
            rowKey="key"
            loading={loading}
            rowSelection={{
              selectedRowKeys: selectedKeys,
              onChange: handleSelectionChange,
              preserveSelectedRowKeys: true,
              getCheckboxProps: (row: TemplateItem) => ({ disabled: row.type !== 'http' }),
            }}
            pagination={{
              current: page,
              pageSize,
              total,
              showSizeChanger: true,
              pageSizeOptions: ['20', '50', '100'],
              showTotal: (count) => `共 ${count} 个模板`,
              onChange: (nextPage, nextPageSize) => {
                setPage(nextPageSize !== pageSize ? 1 : nextPage)
                setPageSize(nextPageSize)
              },
            }}
            scroll={{ x: 1300 }}
            size="middle"
            bordered
          />
        )}

        {selectedKeys.length > 0 && (
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 12 }}>
            <Text type="secondary">已选择 {selectedKeys.length} 个模板</Text>
            <Button onClick={() => setSelectedKeys([])}>清空选择</Button>
          </div>
        )}
      </Card>

      <Drawer
        title="模板详情"
        width={620}
        open={Boolean(detail)}
        onClose={() => setDetail(null)}
      >
        {detail && (
          <>
            <Descriptions bordered column={2} size="small">
              <Descriptions.Item label="名称" span={2}>{detail.name}</Descriptions.Item>
              <Descriptions.Item label="模板 ID" span={2}>{detail.id}</Descriptions.Item>
              <Descriptions.Item label="来源">{detail.source === 'custom' ? '自定义' : '官方'}</Descriptions.Item>
              <Descriptions.Item label="类型">{detail.type}</Descriptions.Item>
              <Descriptions.Item label="严重性"><SeverityTag severity={detail.severity} /></Descriptions.Item>
              <Descriptions.Item label="CVSS">{detail.cvss > 0 ? detail.cvss.toFixed(1) : '-'}</Descriptions.Item>
              <Descriptions.Item label="CWE">{detail.cwe || '-'}</Descriptions.Item>
              <Descriptions.Item label="作者">{detail.author || '-'}</Descriptions.Item>
              <Descriptions.Item label="标签" span={2}>
                <Space size={4} wrap>
                  {(detail.tags || []).map((tag) => (
                    <Tag key={tag} bordered style={{ marginInlineEnd: 0, fontSize: 12 }}>{tag}</Tag>
                  ))}
                </Space>
              </Descriptions.Item>
              <Descriptions.Item label="路径" span={2}>
                <Text copyable style={{ fontSize: 12 }}>{detail.path}</Text>
              </Descriptions.Item>
            </Descriptions>

            <Typography.Title level={5} style={{ marginTop: 20 }}>描述</Typography.Title>
            <Typography.Paragraph style={{ whiteSpace: 'pre-wrap', color: 'var(--skx-label-2)' }}>
              {detail.description || '无描述'}
            </Typography.Paragraph>

            <Button type="primary" onClick={() => scanWithKeys([detail.key])}>使用此模板创建扫描</Button>
          </>
        )}
      </Drawer>
    </>
  )
}

export default TemplateCenter
