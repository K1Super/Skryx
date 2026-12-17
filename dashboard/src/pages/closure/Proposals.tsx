import React, { useState } from 'react'
import {
  Alert, Button, Card, Descriptions, Drawer, Form, Input, Modal, Select, Space, Tag, Typography, message,
} from 'antd'
import { PlusOutlined, ReloadOutlined } from '@ant-design/icons'
import type { ColumnsType } from 'antd/es/table'
import PageActions from '../../components/PageActions'
import { SkxTable, formatDateTime } from '../../components/common'
import { palette } from '../../lib/design'
import { extractErrorMessage } from '../../utils/request'
import { useShieldSites } from '../../hooks/shieldQueries'
import {
  useCompileLoopProposal,
  useCreateLoopProposal,
  useDeployLoopProposal,
  useImportReplaySamples,
  useImportReplaySamplesFromEvents,
  useLoopProposal,
  useLoopProposals,
  useLoopReplays,
  usePromoteLoopProposal,
  useRejectLoopProposal,
  useReplayLoopProposal,
  useReplaySampleStats,
  useRetireLoopProposal,
  type LoopProposal,
  type LoopProposalStatus,
  type LoopReplayRun,
  type ReplaySampleInput,
} from '../../hooks/loopQueries'

const { Text, Paragraph } = Typography

const STATUS_META: Record<LoopProposalStatus, { text: string; color: string }> = {
  draft: { text: '草案', color: palette.orange },
  compiled: { text: '已编译', color: palette.accentText },
  observe: { text: '观测中', color: palette.accentText },
  active: { text: '已阻断', color: palette.green },
  retired: { text: '已回滚', color: palette.label2 },
  rejected: { text: '已驳回', color: palette.red },
}

const STRATEGY_TEXT: Record<string, string> = {
  crs_threshold: 'CRS 阈值',
  virtual_patch: '虚拟补丁',
}

const REPLAY_STATUS_META: Record<string, { text: string; color: string }> = {
  running: { text: '运行中', color: palette.accentText },
  passed: { text: '通过', color: palette.green },
  failed: { text: '未通过', color: palette.red },
  inconclusive: { text: '样本不足', color: palette.orange },
}

interface CreateFormValues {
  site_id: string
  finding_id: string
  title?: string
}

/** 闭环提案：从授权发现生成防护规则，编译诊断通过后进入观测与晋级流程。 */
const LoopProposals: React.FC = () => {
  const [form] = Form.useForm()
  const [page, setPage] = useState(1)
  const pageSize = 20
  const [status, setStatus] = useState<string | undefined>(undefined)
  const [detailID, setDetailID] = useState<string | null>(null)
  const [createOpen, setCreateOpen] = useState(false)
  const [rejectTarget, setRejectTarget] = useState<LoopProposal | null>(null)
  const [rejectReason, setRejectReason] = useState('')

  const proposalsQuery = useLoopProposals(page, pageSize, status)
  const sitesQuery = useShieldSites(1, 100)
  const detailQuery = useLoopProposal(detailID)
  const createProposal = useCreateLoopProposal()
  const compileProposal = useCompileLoopProposal()
  const rejectProposal = useRejectLoopProposal()

  const proposals = proposalsQuery.data?.data || []
  const total = proposalsQuery.data?.total || 0
  const sites = sitesQuery.data?.data || []
  const detail = detailQuery.data

  const [samplesOpen, setSamplesOpen] = useState(false)
  const [samplesText, setSamplesText] = useState('')
  const deployProposal = useDeployLoopProposal()
  const promoteProposal = usePromoteLoopProposal()
  const retireProposal = useRetireLoopProposal()
  const replayProposal = useReplayLoopProposal()
  const replaysQuery = useLoopReplays(detailID)
  const sampleStats = useReplaySampleStats(detail?.site_id, detail?.cwe)
  const importSamples = useImportReplaySamples()
  const importFromEvents = useImportReplaySamplesFromEvents()

  const openCreate = () => {
    form.resetFields()
    setCreateOpen(true)
  }

  const submitCreate = async (values: CreateFormValues) => {
    try {
      const proposal = await createProposal.mutateAsync({
        site_id: values.site_id,
        finding_id: values.finding_id.trim(),
        title: values.title?.trim() || undefined,
      })
      setCreateOpen(false)
      await proposalsQuery.refetch()
      setDetailID(proposal.id)
      if (proposal.status === 'draft') {
        message.warning('提案已创建，但编译诊断未通过，请在详情查看诊断并修正规则')
      } else {
        message.success('提案已生成并通过编译诊断')
      }
    } catch (error) {
      message.error(extractErrorMessage(error, '生成闭环提案失败'))
    }
  }

  const compile = async (proposal: LoopProposal) => {
    try {
      await compileProposal.mutateAsync(proposal.id)
      message.success('编译诊断通过')
      await proposalsQuery.refetch()
    } catch (error) {
      message.error(extractErrorMessage(error, '编译诊断未通过'))
    }
  }

  const submitReject = async () => {
    if (!rejectTarget) return
    try {
      await rejectProposal.mutateAsync({ id: rejectTarget.id, reason: rejectReason.trim() })
      message.success('提案已驳回')
      setRejectTarget(null)
      setRejectReason('')
      await proposalsQuery.refetch()
    } catch (error) {
      message.error(extractErrorMessage(error, '驳回提案失败'))
    }
  }

  const transition = async (
    action: 'deploy' | 'promote' | 'retire',
    proposal: LoopProposal,
  ) => {
    const mutation = action === 'deploy' ? deployProposal : action === 'promote' ? promoteProposal : retireProposal
    const successText = action === 'deploy' ? '已部署到观测态' : action === 'promote' ? '已晋级为阻断态' : '已回滚'
    try {
      await mutation.mutateAsync(proposal.id)
      message.success(successText)
      await proposalsQuery.refetch()
    } catch (error) {
      message.error(extractErrorMessage(error, `${successText}失败`))
    }
  }

  const replay = (proposal: LoopProposal) => {
    Modal.confirm({
      title: '执行回放验证',
      content: '回放会向 shield 数据面发送攻击与业务样本，只做 WAF 判定、不触达上游业务；晋级需要当前规则版本连续两次通过。',
      okText: '开始回放',
      cancelText: '取消',
      centered: true,
      onOk: async () => {
        try {
          const run = await replayProposal.mutateAsync({ id: proposal.id })
          if (run.status === 'passed') {
            message.success('回放通过')
          } else if (run.status === 'inconclusive') {
            message.warning('样本量不足，回放结果为 inconclusive，不参与晋级')
          } else {
            message.error('回放未通过，请查看命中样本与误报率')
          }
        } catch (error) {
          message.error(extractErrorMessage(error, '回放失败'))
          throw error
        }
      },
    })
  }

  const openSamples = () => {
    setSamplesText('')
    setSamplesOpen(true)
  }

  const submitSamples = async () => {
    if (!detail) return
    let samples: ReplaySampleInput[]
    try {
      const parsed = JSON.parse(samplesText)
      if (!Array.isArray(parsed) || parsed.length === 0) {
        throw new Error('样本必须是非空数组')
      }
      samples = parsed as ReplaySampleInput[]
    } catch (error) {
      message.error(error instanceof Error ? error.message : '样本 JSON 不合法')
      return
    }
    try {
      const result = await importSamples.mutateAsync({ siteID: detail.site_id, samples })
      message.success(`已导入 ${result.inserted} 条样本（重复样本自动忽略）`)
      setSamplesOpen(false)
    } catch (error) {
      message.error(extractErrorMessage(error, '导入样本失败'))
    }
  }

  const importBusinessFromEvents = async () => {
    if (!detail) return
    try {
      const result = await importFromEvents.mutateAsync({ siteID: detail.site_id, limit: 500 })
      message.success(`已从通过事件补充 ${result.inserted} 条业务样本`)
    } catch (error) {
      message.error(extractErrorMessage(error, '补充业务样本失败'))
    }
  }

  const columns: ColumnsType<LoopProposal> = [
    {
      title: '提案', key: 'title', width: 320, align: 'left',
      render: (_, proposal) => (
        <div style={{ minWidth: 0 }}>
          <Text strong>{proposal.title}</Text>
          <div className="skx-caption-sm" style={{ marginTop: 2 }}>
            {proposal.cwe || '未标注 CWE'} · 规则 {proposal.rule_id}
          </div>
        </div>
      ),
    },
    {
      title: '策略', dataIndex: 'strategy', key: 'strategy', width: 110,
      render: (value: string) => <Tag>{STRATEGY_TEXT[value] || value}</Tag>,
    },
    {
      title: '状态', dataIndex: 'status', key: 'status', width: 100,
      render: (value: LoopProposalStatus) => {
        const meta = STATUS_META[value] || { text: value, color: palette.label2 }
        return <span className="skx-status" style={{ color: meta.color }}>{meta.text}</span>
      },
    },
    {
      title: '诊断', key: 'diagnosis', width: 130,
      render: (_, proposal) => {
        if (proposal.diagnosis?.ok) {
          return <Tag color="green">通过</Tag>
        }
        const errors = proposal.diagnosis?.errors?.length || 0
        return <Tag color="red">{errors} 项错误</Tag>
      },
    },
    {
      title: '更新时间', dataIndex: 'updated_at', key: 'updated_at', width: 160,
      render: (value: string) => <Text style={{ fontSize: 12 }}>{formatDateTime(value)}</Text>,
    },
    {
      title: '操作', key: 'action', width: 200, fixed: 'right',
      render: (_, proposal) => (
        <Space size={4}>
          <Button type="link" size="small" onClick={() => setDetailID(proposal.id)}>详情</Button>
          <Button
            type="link"
            size="small"
            disabled={proposal.status !== 'draft' && proposal.status !== 'compiled'}
            loading={compileProposal.isPending}
            onClick={() => compile(proposal)}
          >
            编译
          </Button>
          <Button
            type="link"
            size="small"
            danger
            disabled={proposal.status !== 'draft' && proposal.status !== 'compiled'}
            onClick={() => setRejectTarget(proposal)}
          >
            驳回
          </Button>
        </Space>
      ),
    },
  ]

  const replayColumns: ColumnsType<LoopReplayRun> = [
    {
      title: '结果', dataIndex: 'status', key: 'status', width: 90,
      render: (value: string) => {
        const meta = REPLAY_STATUS_META[value] || { text: value, color: palette.label2 }
        return <span className="skx-status" style={{ color: meta.color }}>{meta.text}</span>
      },
    },
    {
      title: '攻击命中', key: 'attack', width: 110,
      render: (_, run) => <Text className="skx-num">{run.attack_blocked}/{run.attack_total}</Text>,
    },
    {
      title: '业务误阻断', key: 'business', width: 110,
      render: (_, run) => <Text className="skx-num">{run.business_blocked}/{run.business_total}</Text>,
    },
    {
      title: '阻断率', dataIndex: 'block_rate', key: 'block_rate', width: 90,
      render: (value: number) => <Text className="skx-num">{(value * 100).toFixed(1)}%</Text>,
    },
    {
      title: '误报率', dataIndex: 'false_positive_rate', key: 'false_positive_rate', width: 90,
      render: (value: number) => <Text className="skx-num">{(value * 100).toFixed(2)}%</Text>,
    },
    {
      title: '版本', dataIndex: 'proposal_version', key: 'proposal_version', width: 70,
      render: (value: number) => <Text className="skx-num">v{value}</Text>,
    },
    {
      title: '时间', dataIndex: 'started_at', key: 'started_at', width: 160,
      render: (value: string) => <Text style={{ fontSize: 12 }}>{formatDateTime(value)}</Text>,
    },
  ]

  return (
    <>
      <PageActions>
        <Select
          allowClear
          placeholder="全部状态"
          style={{ width: 140 }}
          value={status}
          onChange={(value) => { setStatus(value); setPage(1) }}
          options={Object.entries(STATUS_META).map(([value, meta]) => ({ value, label: meta.text }))}
        />
        <Button icon={<ReloadOutlined />} loading={proposalsQuery.isFetching} onClick={() => proposalsQuery.refetch()}>
          刷新
        </Button>
        <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>生成提案</Button>
      </PageActions>

      <Card>
        {proposals.length === 0 && !proposalsQuery.isFetching ? (
          <Alert
            type="info"
            showIcon
            message="暂无闭环提案"
            description="从已验证的发现生成规则提案：系统按 CWE 选择 CRS 阈值收紧或参数级虚拟补丁，生成后立即编译诊断。部署与回放晋级在后续批次开放。"
          />
        ) : (
          <SkxTable
            dataSource={proposals}
            columns={columns}
            rowKey="id"
            loading={proposalsQuery.isFetching && !proposalsQuery.data}
            pagination={{
              current: page,
              pageSize,
              total,
              showTotal: (count) => `共 ${count} 个提案`,
              onChange: (nextPage) => setPage(nextPage),
            }}
            scroll={{ x: 1020 }}
            size="middle"
            bordered
          />
        )}
      </Card>

      <Modal
        title="生成闭环提案"
        open={createOpen}
        onCancel={() => setCreateOpen(false)}
        onOk={() => form.submit()}
        okText="生成"
        cancelText="取消"
        confirmLoading={createProposal.isPending}
        destroyOnClose
      >
        <Form form={form} layout="vertical" onFinish={submitCreate} preserve={false}>
          <Form.Item label="防护站点" name="site_id" rules={[{ required: true, message: '请选择防护站点' }]}>
            <Select
              placeholder="选择站点"
              options={sites.map((site) => ({ value: site.id, label: site.name }))}
            />
          </Form.Item>
          <Form.Item
            label="发现 ID"
            name="finding_id"
            rules={[{ required: true, message: '请输入发现 ID' }]}
            extra="从漏洞详情复制 UUID；误报发现不能生成提案"
          >
            <Input placeholder="00000000-0000-0000-0000-000000000000" />
          </Form.Item>
          <Form.Item label="标题（可选）" name="title">
            <Input placeholder="留空则按 CWE 自动命名" maxLength={200} />
          </Form.Item>
          <Alert
            type="info"
            showIcon
            message="生成规则后立即编译"
            description="编译通过进入 compiled；失败保留草案并返回行号、错误码与修复建议。部署与回放晋级在后续批次开放。"
          />
        </Form>
      </Modal>

      <Modal
        title="驳回提案"
        open={Boolean(rejectTarget)}
        onCancel={() => { setRejectTarget(null); setRejectReason('') }}
        onOk={submitReject}
        okText="驳回"
        okButtonProps={{ danger: true }}
        cancelText="取消"
        confirmLoading={rejectProposal.isPending}
        destroyOnClose
      >
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          <Text>驳回后提案不会再进入部署流程，原因会写入审计。</Text>
          <Input.TextArea
            rows={3}
            maxLength={200}
            value={rejectReason}
            onChange={(event) => setRejectReason(event.target.value)}
            placeholder="例如：该路径已由策略阈值覆盖"
          />
        </Space>
      </Modal>

      <Modal
        title="导入回放样本"
        width={720}
        open={samplesOpen}
        onCancel={() => setSamplesOpen(false)}
        onOk={submitSamples}
        okText="导入"
        cancelText="取消"
        confirmLoading={importSamples.isPending}
        destroyOnClose
      >
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          <Alert
            type="info"
            showIcon
            message="样本只打 shield 数据面，不触达上游业务"
            description="同一站点、同类、同方法、同路径的样本自动去重；Host 与回放令牌头会被忽略"
          />
          <Input.TextArea
            rows={10}
            value={samplesText}
            onChange={(event) => setSamplesText(event.target.value)}
            placeholder={[
              '[',
              '  {"kind":"attack","method":"GET","path":"/search?q=1%27%20or%20%271%27%3D%271","cwe":"CWE-89"},',
              '  {"kind":"business","method":"GET","path":"/home"}',
              ']',
            ].join('\n')}
          />
        </Space>
      </Modal>

      <Drawer
        title="提案详情"
        width={760}
        open={Boolean(detailID)}
        onClose={() => setDetailID(null)}
        destroyOnClose
      >
        {detail && (
          <Space direction="vertical" size={16} style={{ width: '100%' }}>
            <Descriptions column={2} size="small" bordered>
              <Descriptions.Item label="标题" span={2}>{detail.title}</Descriptions.Item>
              <Descriptions.Item label="状态">
                <Tag color={STATUS_META[detail.status]?.color}>{STATUS_META[detail.status]?.text || detail.status}</Tag>
              </Descriptions.Item>
              <Descriptions.Item label="策略">{STRATEGY_TEXT[detail.strategy] || detail.strategy}</Descriptions.Item>
              <Descriptions.Item label="CWE">{detail.cwe || '-'}</Descriptions.Item>
              <Descriptions.Item label="规则 ID">{detail.rule_id}</Descriptions.Item>
              <Descriptions.Item label="发现 ID">
                <Text copyable style={{ fontSize: 12 }}>{detail.finding_id}</Text>
              </Descriptions.Item>
              <Descriptions.Item label="站点 ID">
                <Text copyable style={{ fontSize: 12 }}>{detail.site_id}</Text>
              </Descriptions.Item>
              <Descriptions.Item label="版本">v{detail.version}</Descriptions.Item>
              <Descriptions.Item label="更新时间">{formatDateTime(detail.updated_at)}</Descriptions.Item>
            </Descriptions>

            <div>
              <Text strong>规则文本</Text>
              <pre style={{
                marginTop: 8, padding: 12, background: palette.fill, borderRadius: 6,
                fontSize: 12, whiteSpace: 'pre-wrap', wordBreak: 'break-all',
              }}>
                {detail.rule_text}
              </pre>
            </div>

            {detail.diagnosis?.ok ? (
              <Alert type="success" showIcon message="编译诊断通过" description="规则已通过 Coraza 解析，可以进入部署流程" />
            ) : (
              <Alert
                type="error"
                showIcon
                message="编译诊断未通过"
                description="修正规则后重新编译；失败诊断的提案不会进入部署"
              />
            )}
            {(detail.diagnosis?.errors || []).map((item) => (
              <Alert
                key={`${item.line}-${item.code}`}
                type="error"
                showIcon
                message={`第 ${item.line} 行 · ${item.code}`}
                description={`${item.message}${item.suggestion ? `（建议：${item.suggestion}）` : ''}`}
              />
            ))}
            {(detail.diagnosis?.warnings || []).map((warning) => (
              <Alert key={warning} type="warning" showIcon message={warning} />
            ))}

            {detail.rule_diff && (
              <div>
                <Text strong>规则 diff</Text>
                <Paragraph style={{ marginTop: 8 }}>
                  <pre style={{
                    padding: 12, background: palette.fill, borderRadius: 6, fontSize: 12,
                    whiteSpace: 'pre-wrap', wordBreak: 'break-all',
                  }}>
                    {detail.rule_diff}
                  </pre>
                </Paragraph>
              </div>
            )}

            <Space>
              <Text strong>回放样本</Text>
              <div style={{ marginTop: 6, marginBottom: 8 }}>
                <Text type="secondary" style={{ fontSize: 12 }}>
                  晋级要求攻击样本 ≥ {sampleStats.data?.min_attack ?? 100}，业务样本 ≥ {sampleStats.data?.min_business ?? 500}
                </Text>
              </div>
              <Space wrap>
                <Tag color={(sampleStats.data?.attack || 0) >= (sampleStats.data?.min_attack ?? 100) ? 'green' : 'orange'}>
                  攻击 {sampleStats.data?.attack || 0}/{sampleStats.data?.min_attack ?? 100}
                </Tag>
                <Tag color={(sampleStats.data?.business || 0) >= (sampleStats.data?.min_business ?? 500) ? 'green' : 'orange'}>
                  业务 {sampleStats.data?.business || 0}/{sampleStats.data?.min_business ?? 500}
                </Tag>
                <Button size="small" onClick={openSamples}>导入样本</Button>
                <Button size="small" loading={importFromEvents.isPending} onClick={importBusinessFromEvents}>
                  从事件补充业务样本
                </Button>
              </Space>
            </Space>

            <div>
              <Space style={{ width: '100%', justifyContent: 'space-between' }}>
                <Text strong>回放历史</Text>
                <Text type="secondary" style={{ fontSize: 12 }}>晋级需要当前版本连续两次通过</Text>
              </Space>
              <div style={{ marginTop: 8 }}>
                <SkxTable
                  dataSource={replaysQuery.data?.data || []}
                  columns={replayColumns}
                  rowKey="id"
                  pagination={false}
                  size="small"
                  bordered
                  loading={replaysQuery.isFetching && !replaysQuery.data}
                  scroll={{ x: 760 }}
                />
              </div>
            </div>

            <Space wrap>
              <Button
                type="primary"
                disabled={detail.status !== 'compiled'}
                loading={deployProposal.isPending}
                onClick={() => transition('deploy', detail)}
              >
                部署观测
              </Button>
              <Button
                disabled={detail.status !== 'compiled' && detail.status !== 'observe'}
                loading={replayProposal.isPending}
                onClick={() => replay(detail)}
              >
                执行回放
              </Button>
              <Button
                disabled={detail.status !== 'observe'}
                loading={promoteProposal.isPending}
                onClick={() => transition('promote', detail)}
              >
                晋级阻断
              </Button>
              <Button
                danger
                disabled={detail.status !== 'observe' && detail.status !== 'active'}
                loading={retireProposal.isPending}
                onClick={() => transition('retire', detail)}
              >
                回滚
              </Button>
              <Button
                disabled={detail.status !== 'draft' && detail.status !== 'compiled'}
                loading={compileProposal.isPending}
                onClick={() => compile(detail)}
              >
                重新编译
              </Button>
              <Button
                danger
                disabled={detail.status !== 'draft' && detail.status !== 'compiled'}
                onClick={() => setRejectTarget(detail)}
              >
                驳回
              </Button>
            </Space>
          </Space>
        )}
      </Drawer>
    </>
  )
}

export default LoopProposals
