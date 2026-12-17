import React, { useEffect, useState } from 'react'
import {
  Alert, Button, Card, Checkbox, Form, Input, Modal, Select, Space, Switch, Tag, Typography, message,
} from 'antd'
import { PlusOutlined, ReloadOutlined } from '@ant-design/icons'
import type { ColumnsType } from 'antd/es/table'
import PageActions from '../../components/PageActions'
import { SkxTable, formatDateTime } from '../../components/common'
import { palette } from '../../lib/design'
import { extractErrorMessage } from '../../utils/request'
import {
  useCreateShieldSite,
  useDeleteShieldSite,
  useShieldPolicies,
  useShieldSites,
  useUpdateShieldSite,
  useVerifyShieldHostname,
  type ShieldSite,
} from '../../hooks/shieldQueries'

const { Text, Paragraph } = Typography

const MODE_META: Record<string, { text: string; color: string }> = {
  observe: { text: '观察', color: palette.accentText },
  block: { text: '阻断', color: palette.red },
}

const TLS_META: Record<string, { text: string; color: string }> = {
  off: { text: 'HTTP', color: palette.label2 },
  static: { text: '静态证书', color: palette.accentText },
  acme: { text: 'ACME', color: palette.green },
}

interface ShieldSiteFormValues {
  name: string
  upstream_url: string
  hostnames?: string[]
  policy_id?: string
  mode?: string
  fail_mode?: string
  tls_mode?: string
  enabled?: boolean
  confirm_block?: boolean
}

/** 防护站点管理：站点接入、域名归属验证与观察/阻断模式切换。 */
const ShieldSites: React.FC = () => {
  const [form] = Form.useForm()
  const [page, setPage] = useState(1)
  const pageSize = 20
  const [editing, setEditing] = useState<ShieldSite | null | undefined>(undefined)
  const [verifySite, setVerifySite] = useState<ShieldSite | null>(null)
  const [verifyHostname, setVerifyHostname] = useState<string | undefined>(undefined)
  const [verifyMethod, setVerifyMethod] = useState('file')

  const sitesQuery = useShieldSites(page, pageSize)
  const policiesQuery = useShieldPolicies()
  const createSite = useCreateShieldSite()
  const updateSite = useUpdateShieldSite()
  const deleteSite = useDeleteShieldSite()
  const verifyHostnameMutation = useVerifyShieldHostname()
  const mode = Form.useWatch('mode', form)
  const tlsMode = Form.useWatch('tls_mode', form) || 'off'

  const sites = sitesQuery.data?.data || []
  const total = sitesQuery.data?.total || 0
  const policies = policiesQuery.data?.data || []
  const selectedHostname = verifySite?.hostnames.find((item) => item.hostname === verifyHostname)

  useEffect(() => {
    if (verifySite) {
      const first = verifySite.hostnames.find((item) => !item.verified_at) || verifySite.hostnames[0]
      setVerifyHostname(first?.hostname)
      setVerifyMethod('file')
    }
  }, [verifySite])

  const openCreate = () => {
    setEditing(null)
    form.resetFields()
    form.setFieldsValue({
      mode: 'observe', fail_mode: 'open', tls_mode: 'off', enabled: true, hostnames: [],
    })
  }

  const openEdit = (site: ShieldSite) => {
    setEditing(site)
    form.setFieldsValue({
      name: site.name,
      upstream_url: site.upstream_url,
      hostnames: site.hostnames.map((item) => item.hostname),
      policy_id: site.policy_id,
      mode: site.mode,
      fail_mode: site.fail_mode,
      tls_mode: site.tls_mode,
      enabled: site.enabled,
      confirm_block: false,
    })
  }

  const submit = async (values: ShieldSiteFormValues) => {
    const input = {
      name: values.name,
      upstream_url: values.upstream_url,
      tls_mode: values.tls_mode || 'off',
      policy_id: values.policy_id || undefined,
      mode: values.mode || 'observe',
      fail_mode: values.fail_mode || 'open',
      enabled: values.enabled !== false,
      hostnames: values.hostnames || [],
      confirm_block: Boolean(values.confirm_block),
    }
    try {
      if (editing) {
        await updateSite.mutateAsync({ siteID: editing.id, input })
        message.success('站点已更新')
      } else {
        await createSite.mutateAsync(input)
        message.success('站点已创建，请完成域名归属验证')
      }
      setEditing(undefined)
      await sitesQuery.refetch()
    } catch (error) {
      message.error(extractErrorMessage(error, '保存防护站点失败'))
    }
  }

  const confirmDelete = (site: ShieldSite) => {
    Modal.confirm({
      title: '删除防护站点',
      content: `删除后 ${site.name} 的域名将立即停止路由，且无法恢复`,
      okText: '删除',
      cancelText: '取消',
      okButtonProps: { danger: true },
      centered: true,
      onOk: async () => {
        try {
          await deleteSite.mutateAsync(site.id)
          message.success('站点已删除')
          await sitesQuery.refetch()
        } catch (error) {
          message.error(extractErrorMessage(error, '删除站点失败'))
          throw error
        }
      },
    })
  }

  const submitVerify = async () => {
    if (!verifySite || !verifyHostname) {
      message.warning('请选择要验证的域名')
      return
    }
    try {
      const record = await verifyHostnameMutation.mutateAsync({
        siteID: verifySite.id,
        hostname: verifyHostname,
        method: verifyMethod,
      })
      message.success('域名归属验证通过')
      setVerifySite((current) => (current ? {
        ...current,
        hostnames: current.hostnames.map((item) => (
          item.hostname === record.hostname ? record : item
        )),
      } : current))
      await sitesQuery.refetch()
    } catch (error) {
      message.error(extractErrorMessage(error, '域名验证失败'))
    }
  }

  const columns: ColumnsType<ShieldSite> = [
    {
      title: '站点', dataIndex: 'name', key: 'name', width: 220, align: 'left',
      render: (name: string, site) => (
        <div style={{ minWidth: 0 }}>
          <Space size={6}>
            <Text strong>{name}</Text>
            <Tag color={site.enabled ? 'green' : 'default'}>{site.enabled ? '启用' : '停用'}</Tag>
          </Space>
          <div className="skx-caption-sm" style={{ marginTop: 2 }}>{site.upstream_url}</div>
        </div>
      ),
    },
    {
      title: '域名', key: 'hostnames', width: 300, align: 'left',
      render: (_, site) => {
        const verified = site.hostnames.filter((item) => item.verified_at).length
        return (
          <Space direction="vertical" size={2} style={{ width: '100%' }}>
            <Space size={6} wrap>
              <Tag color={verified > 0 ? 'green' : 'orange'}>
                {verified}/{site.hostnames.length} 已验证
              </Tag>
              {site.hostnames.slice(0, 3).map((item) => (
                <Tag key={item.hostname} color={item.verified_at ? 'green' : undefined}>
                  {item.hostname}
                </Tag>
              ))}
              {site.hostnames.length > 3 && <Text type="secondary">等 {site.hostnames.length} 个</Text>}
            </Space>
          </Space>
        )
      },
    },
    {
      title: '模式', dataIndex: 'mode', key: 'mode', width: 90,
      render: (value: string) => {
        const meta = MODE_META[value] || { text: value, color: palette.label2 }
        return <span className="skx-status" style={{ color: meta.color }}>{meta.text}</span>
      },
    },
    {
      title: 'TLS', dataIndex: 'tls_mode', key: 'tls_mode', width: 100,
      render: (value: string) => {
        const meta = TLS_META[value] || TLS_META.off
        return <span className="skx-status" style={{ color: meta.color }}>{meta.text}</span>
      },
    },
    {
      title: '策略', key: 'policy', width: 150,
      render: (_, site) => <Text style={{ fontSize: 12 }}>{site.policy?.name || '-'}</Text>,
    },
    {
      title: '版本', dataIndex: 'version', key: 'version', width: 70,
      render: (value: number) => <Text className="skx-num" style={{ fontSize: 12 }}>v{value}</Text>,
    },
    {
      title: '更新时间', dataIndex: 'updated_at', key: 'updated_at', width: 160,
      render: (value: string) => <Text style={{ fontSize: 12 }}>{formatDateTime(value)}</Text>,
    },
    {
      title: '操作', key: 'action', width: 200, fixed: 'right',
      render: (_, site) => (
        <Space size={4}>
          <Button type="link" size="small" onClick={() => setVerifySite(site)}>验证域名</Button>
          <Button type="link" size="small" onClick={() => openEdit(site)}>编辑</Button>
          <Button type="link" size="small" danger onClick={() => confirmDelete(site)}>删除</Button>
        </Space>
      ),
    },
  ]

  return (
    <>
      <PageActions>
        <Button icon={<ReloadOutlined />} loading={sitesQuery.isFetching} onClick={() => sitesQuery.refetch()}>
          刷新
        </Button>
        <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>新建站点</Button>
      </PageActions>

      <Card>
        {sites.length === 0 && !sitesQuery.isFetching ? (
          <Alert
            type="info"
            showIcon
            message="尚未接入防护站点"
            description="创建站点并完成域名归属验证后，shield 数据面才会按 Host 路由流量；未验证域名不会进入观察或阻断模式。"
          />
        ) : (
          <SkxTable
            dataSource={sites}
            columns={columns}
            rowKey="id"
            loading={sitesQuery.isFetching && !sitesQuery.data}
            pagination={{
              current: page,
              pageSize,
              total,
              showTotal: (count) => `共 ${count} 个站点`,
              onChange: (nextPage) => setPage(nextPage),
            }}
            scroll={{ x: 1290 }}
            size="middle"
            bordered
          />
        )}
      </Card>

      <Modal
        title={editing ? '编辑防护站点' : '新建防护站点'}
        width={760}
        open={editing !== undefined}
        onCancel={() => setEditing(undefined)}
        onOk={() => form.submit()}
        okText="保存"
        cancelText="取消"
        confirmLoading={createSite.isPending || updateSite.isPending}
        destroyOnClose
      >
        <Form form={form} layout="vertical" onFinish={submit} preserve={false}>
          <Form.Item label="站点名称" name="name" rules={[{ required: true, message: '请输入站点名称' }]}>
            <Input placeholder="例如 官网博客" />
          </Form.Item>
          <Form.Item
            label="上游地址"
            name="upstream_url"
            rules={[{ required: true, message: '请输入上游地址' }]}
            extra="仅支持 http/https，可带基础路径，例如 http://127.0.0.1:9000/app"
          >
            <Input placeholder="http://127.0.0.1:9000" />
          </Form.Item>
          <Form.Item
            label="域名"
            name="hostnames"
            rules={[{ required: true, message: '至少填写一个域名' }]}
            extra="输入后回车添加；新增域名默认未验证，验证通过后才会进入数据面路由"
          >
            <Select mode="tags" placeholder="例如 example.com" tokenSeparators={[',', ' ']} />
          </Form.Item>
          <Space size={24} wrap style={{ width: '100%' }}>
            <Form.Item label="策略" name="policy_id" style={{ minWidth: 240 }}>
              <Select
                allowClear
                placeholder="默认策略"
                options={policies.map((policy) => ({ value: policy.id, label: policy.name }))}
              />
            </Form.Item>
            <Form.Item label="防护模式" name="mode" style={{ minWidth: 150 }}>
              <Select options={[{ value: 'observe', label: '观察' }, { value: 'block', label: '阻断' }]} />
            </Form.Item>
            <Form.Item label="故障模式" name="fail_mode" style={{ minWidth: 150 }}>
              <Select options={[{ value: 'open', label: '故障放行' }, { value: 'closed', label: '故障阻断' }]} />
            </Form.Item>
            <Form.Item
              label="TLS 模式"
              name="tls_mode"
              style={{ minWidth: 190 }}
              extra="静态证书放 data/shield/certs/{域名}.crt 与 .key；ACME 需在 shield 启用 SHIELD_ACME_ENABLED"
            >
              <Select options={[
                { value: 'off', label: 'HTTP（不加密）' },
                { value: 'static', label: '静态证书' },
                { value: 'acme', label: 'ACME 自动签发' },
              ]} />
            </Form.Item>
            <Form.Item label="启用" name="enabled" valuePropName="checked">
              <Switch />
            </Form.Item>
          </Space>
          {mode === 'block' && (
            <Form.Item name="confirm_block" valuePropName="checked">
              <Checkbox>
                我确认该站点已完成观察期业务回归，并接受阻断可能带来的业务影响
              </Checkbox>
            </Form.Item>
          )}
          {tlsMode !== 'off' && (
            <Alert
              type="info"
              showIcon
              style={{ marginBottom: 12 }}
              message="HTTPS 接入需完成域名归属验证"
              description="shield 仅对已验证域名提供证书，HTTP 入口会 301 跳转到 HTTPS；未知 SNI 握手直接拒绝。"
            />
          )}
          <Text type="secondary" style={{ fontSize: 12 }}>
            阻断模式需要至少一个已验证域名；管理接口会记录审计
          </Text>
        </Form>
      </Modal>

      <Modal
        title="域名归属验证"
        open={Boolean(verifySite)}
        onCancel={() => setVerifySite(null)}
        onOk={submitVerify}
        okText="开始验证"
        cancelText="关闭"
        confirmLoading={verifyHostnameMutation.isPending}
        destroyOnClose
      >
        {verifySite && (
          <Space direction="vertical" size={12} style={{ width: '100%' }}>
            <Select
              style={{ width: '100%' }}
              value={verifyHostname}
              onChange={setVerifyHostname}
              options={verifySite.hostnames.map((item) => ({
                value: item.hostname,
                label: `${item.hostname}${item.verified_at ? '（已验证）' : ''}`,
              }))}
            />
            <Select
              style={{ width: '100%' }}
              value={verifyMethod}
              onChange={setVerifyMethod}
              options={[
                { value: 'file', label: 'HTTP 文件（/.well-known/skryx-verification.txt）' },
                { value: 'dns', label: 'DNS TXT（_skryx-verification.<域名>）' },
              ]}
            />
            {selectedHostname && (
              <>
                <Paragraph style={{ marginBottom: 0 }}>
                  将以下令牌写入验证位置，内容必须完全一致：
                </Paragraph>
                <Text code copyable>{selectedHostname.verification_token || '令牌缺失，请重新保存站点'}</Text>
                <Alert
                  type="info"
                  showIcon
                  message={verifyMethod === 'file'
                    ? `请确保 http://${selectedHostname.hostname}/.well-known/skryx-verification.txt 可访问`
                    : `请添加 TXT 记录 _skryx-verification.${selectedHostname.hostname}`}
                />
                {selectedHostname.last_error && (
                  <Alert type="warning" showIcon message={`上次验证失败：${selectedHostname.last_error}`} />
                )}
              </>
            )}
          </Space>
        )}
      </Modal>
    </>
  )
}

export default ShieldSites
