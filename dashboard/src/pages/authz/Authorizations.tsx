import React from 'react'
import {
  Button, Card, Col, DatePicker, Form, Input, Row, Select, Space, Table, Typography, message,
} from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { Dayjs } from 'dayjs'
import request, { extractErrorMessage } from '../../utils/request'
import { formatDateTime } from '../../components/common'
import { palette } from '../../lib/design'

const { Text } = Typography

interface Asset {
  id: string
  kind: string
  value: string
  normalized: string
  environment: string
  tags?: string[]
  created_at: string
}

interface Authorization {
  id: string
  asset_id: string
  asset_value?: string
  scope: Record<string, unknown>
  allowed_cidrs?: string[]
  not_before: string
  not_after: string
  approved_by: string
  document_ref: string
  status: string
  created_at: string
}

interface ListResponse<T> {
  data: T[]
  total: number
  page: number
  pageSize: number
}

interface AssetFormValues {
  kind: string
  value: string
  environment: string
  tags?: string[]
}

interface AuthorizationFormValues {
  assetId: string
  paths?: string[]
  excludePaths?: string[]
  ports?: string[]
  allowedCidrs?: string[]
  notBefore?: Dayjs
  notAfter?: Dayjs
  documentRef: string
}

const KIND_LABELS: Record<string, string> = {
  domain: '域名',
  ip: 'IP',
  cidr: 'CIDR',
  url: 'URL',
}

const ENVIRONMENT_LABELS: Record<string, string> = {
  prod: '生产',
  staging: '预发布',
  lab: '实验',
}

const AuthorizationsPage: React.FC = () => {
  const queryClient = useQueryClient()
  const [assetForm] = Form.useForm<AssetFormValues>()
  const [authForm] = Form.useForm<AuthorizationFormValues>()

  const assetsQuery = useQuery({
    queryKey: ['assets'],
    queryFn: () => request.get('/assets', { params: { page: 1, pageSize: 200 } }) as Promise<ListResponse<Asset>>,
  })
  const authorizationsQuery = useQuery({
    queryKey: ['authorizations'],
    queryFn: () => request.get('/authorizations', {
      params: { page: 1, pageSize: 200 },
    }) as Promise<ListResponse<Authorization>>,
  })

  const createAsset = useMutation({
    mutationFn: (values: AssetFormValues) => request.post('/assets', values) as Promise<Asset>,
    onSuccess: () => {
      message.success('资产已创建')
      assetForm.resetFields()
      queryClient.invalidateQueries({ queryKey: ['assets'] })
    },
    onError: (error) => message.error(extractErrorMessage(error, '创建资产失败')),
  })

  const createAuthorization = useMutation({
    mutationFn: (values: AuthorizationFormValues) => {
      const scope: Record<string, unknown> = {}
      if (values.paths?.length) scope.paths = values.paths
      if (values.excludePaths?.length) scope.exclude_paths = values.excludePaths
      const ports = (values.ports || [])
        .map((item) => Number(item))
        .filter((item) => Number.isInteger(item) && item > 0 && item <= 65535)
      if (ports.length) scope.ports = ports
      return request.post('/authorizations', {
        asset_id: values.assetId,
        scope,
        allowed_cidrs: values.allowedCidrs || [],
        not_before: values.notBefore?.toISOString(),
        not_after: values.notAfter?.toISOString(),
        document_ref: values.documentRef,
      }) as Promise<Authorization>
    },
    onSuccess: () => {
      message.success('授权已创建')
      authForm.resetFields()
      queryClient.invalidateQueries({ queryKey: ['authorizations'] })
    },
    onError: (error) => message.error(extractErrorMessage(error, '创建授权失败')),
  })

  const revokeAuthorization = useMutation({
    mutationFn: (id: string) => request.post(`/authorizations/${id}/revoke`) as Promise<unknown>,
    onSuccess: () => {
      message.success('授权已吊销')
      queryClient.invalidateQueries({ queryKey: ['authorizations'] })
    },
    onError: (error) => message.error(extractErrorMessage(error, '吊销授权失败')),
  })

  const assetColumns: ColumnsType<Asset> = [
    {
      title: '类型',
      dataIndex: 'kind',
      width: 90,
      render: (kind: string) => KIND_LABELS[kind] || kind,
    },
    { title: '资产', dataIndex: 'value' },
    {
      title: '环境',
      dataIndex: 'environment',
      width: 100,
      render: (environment: string) => ENVIRONMENT_LABELS[environment] || environment,
    },
    {
      title: '标签',
      dataIndex: 'tags',
      render: (tags: string[] = []) => tags.join(' / ') || '-',
    },
    {
      title: '创建时间',
      dataIndex: 'created_at',
      width: 180,
      render: (value: string) => formatDateTime(value),
    },
  ]

  const authorizationColumns: ColumnsType<Authorization> = [
    { title: '资产', dataIndex: 'asset_value', render: (value?: string) => value || '-' },
    {
      title: '状态',
      dataIndex: 'status',
      width: 90,
      render: (status: string) => (
        <Text style={{ color: status === 'active' ? palette.green : palette.red }}>
          {status === 'active' ? '有效' : status === 'revoked' ? '已吊销' : '已过期'}
        </Text>
      ),
    },
    {
      title: '有效期',
      key: 'validity',
      width: 300,
      render: (_, record) => `${formatDateTime(record.not_before)} 至 ${formatDateTime(record.not_after)}`,
    },
    { title: '批准人', dataIndex: 'approved_by', width: 110 },
    { title: '凭证引用', dataIndex: 'document_ref' },
    {
      title: '操作',
      key: 'actions',
      width: 90,
      render: (_, record) => (
        record.status === 'active' ? (
          <Button
            type="link"
            danger
            onClick={() => {
              revokeAuthorization.mutate(record.id)
            }}
          >
            吊销
          </Button>
        ) : null
      ),
    },
  ]

  const assets = assetsQuery.data?.data || []
  const authorizations = authorizationsQuery.data?.data || []

  return (
    <Space direction="vertical" size={16} style={{ width: '100%' }}>
      <Card title="资产">
        <Form form={assetForm} layout="vertical" onFinish={(values) => createAsset.mutate(values)}>
          <Row gutter={16}>
            <Col xs={24} md={4}>
              <Form.Item label="类型" name="kind" rules={[{ required: true, message: '请选择类型' }]}>
                <Select options={Object.entries(KIND_LABELS).map(([value, label]) => ({ value, label }))} />
              </Form.Item>
            </Col>
            <Col xs={24} md={7}>
              <Form.Item label="资产值" name="value" rules={[{ required: true, message: '请输入资产值' }]}>
                <Input />
              </Form.Item>
            </Col>
            <Col xs={24} md={4}>
              <Form.Item label="环境" name="environment" rules={[{ required: true, message: '请选择环境' }]}>
                <Select options={Object.entries(ENVIRONMENT_LABELS).map(([value, label]) => ({ value, label }))} />
              </Form.Item>
            </Col>
            <Col xs={24} md={6}>
              <Form.Item label="标签" name="tags">
                <Select mode="tags" />
              </Form.Item>
            </Col>
            <Col xs={24} md={3}>
              <Form.Item label=" ">
                <Button htmlType="submit" loading={createAsset.isPending}>创建资产</Button>
              </Form.Item>
            </Col>
          </Row>
        </Form>
        <Table
          rowKey="id"
          size="small"
          pagination={false}
          columns={assetColumns}
          dataSource={assets}
          loading={assetsQuery.isLoading}
        />
      </Card>

      <Card title="授权">
        <Form form={authForm} layout="vertical" onFinish={(values) => createAuthorization.mutate(values)}>
          <Row gutter={16}>
            <Col xs={24} md={8}>
              <Form.Item label="资产" name="assetId" rules={[{ required: true, message: '请选择资产' }]}>
                <Select
                  options={assets.map((asset) => ({
                    value: asset.id,
                    label: `${asset.value}（${KIND_LABELS[asset.kind] || asset.kind}）`,
                  }))}
                />
              </Form.Item>
            </Col>
            <Col xs={24} md={8}>
              <Form.Item label="凭证引用" name="documentRef" rules={[{ required: true, message: '请输入凭证引用' }]}>
                <Input />
              </Form.Item>
            </Col>
            <Col xs={24} md={4}>
              <Form.Item label="开始时间" name="notBefore">
                <DatePicker showTime style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col xs={24} md={4}>
              <Form.Item
                label="结束时间"
                name="notAfter"
                rules={[{ required: true, message: '请选择结束时间' }]}
              >
                <DatePicker showTime style={{ width: '100%' }} />
              </Form.Item>
            </Col>
          </Row>
          <Row gutter={16}>
            <Col xs={24} md={6}>
              <Form.Item label="包含路径" name="paths">
                <Select mode="tags" />
              </Form.Item>
            </Col>
            <Col xs={24} md={6}>
              <Form.Item label="排除路径" name="excludePaths">
                <Select mode="tags" />
              </Form.Item>
            </Col>
            <Col xs={24} md={5}>
              <Form.Item label="端口" name="ports">
                <Select mode="tags" />
              </Form.Item>
            </Col>
            <Col xs={24} md={5}>
              <Form.Item label="允许地址段" name="allowedCidrs">
                <Select mode="tags" />
              </Form.Item>
            </Col>
            <Col xs={24} md={2}>
              <Form.Item label=" ">
                <Button htmlType="submit" loading={createAuthorization.isPending}>创建授权</Button>
              </Form.Item>
            </Col>
          </Row>
        </Form>
        <Table
          rowKey="id"
          size="small"
          pagination={false}
          columns={authorizationColumns}
          dataSource={authorizations}
          loading={authorizationsQuery.isLoading}
        />
      </Card>
    </Space>
  )
}

export default AuthorizationsPage
