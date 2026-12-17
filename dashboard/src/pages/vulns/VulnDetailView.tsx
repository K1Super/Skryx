import React, { useEffect, useState } from 'react'
import { Alert, Button, Card, Descriptions, Empty, Space, Spin, Tag, Typography, message } from 'antd'
import { ArrowLeftOutlined, ReloadOutlined, ThunderboltOutlined } from '@ant-design/icons'
import { useNavigate, useParams } from 'react-router-dom'
import PageActions from '../../components/PageActions'
import { SeverityTag, formatDateTime } from '../../components/common'
import { palette } from '../../lib/design'
import { useFindingDetail, useUpdateResultStatus, type ScanResultItem } from '../../hooks/scanQueries'
import { useVerifications, useVerifyFinding, downloadEvidence } from '../../hooks/offenseQueries'
import { extractErrorMessage } from '../../utils/request'
import {
  VERIFY_CLASS_LABEL, VERIFY_META, confidenceOf, statusOf, verificationSummary,
} from './vulnMeta'

const { Text, Paragraph } = Typography

/**
 * 发现详情路由页：直接按 finding ID 加载，支持刷新与分享，
 * 列表页不再内嵌抽屉，详情逻辑只维护一份。
 */
const VulnDetailView: React.FC = () => {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const detailQuery = useFindingDetail(id)
  const [vuln, setVuln] = useState<ScanResultItem | null>(null)
  const verifications = useVerifications(id)
  const updateStatus = useUpdateResultStatus()
  const verifyFinding = useVerifyFinding()

  useEffect(() => {
    if (detailQuery.data) {
      setVuln(detailQuery.data)
    }
  }, [detailQuery.data])

  const backToList = () => {
    navigate(vuln?.task_id ? `/offense/findings?task_id=${vuln.task_id}` : '/offense/findings')
  }

  const changeStatus = (status: string) => {
    if (!vuln) return
    updateStatus.mutate({ resultId: vuln.id, status }, {
      onSuccess: () => {
        message.success('漏洞状态已更新')
        setVuln({ ...vuln, status })
      },
      onError: (error: unknown) => {
        message.error(extractErrorMessage(error, '更新漏洞状态失败'))
      },
    })
  }

  const runVerification = async () => {
    if (!vuln) return
    try {
      const record = await verifyFinding.mutateAsync(vuln.id)
      const summary = verificationSummary(record)
      if (record.status === 'verified') {
        message.success(summary === '-' ? '验证通过' : summary)
        setVuln({ ...vuln, status: 'verified' })
      } else if (record.status === 'inconclusive') {
        message.warning(summary)
      } else {
        message.error(summary)
      }
    } catch (error) {
      message.error(extractErrorMessage(error, '验证失败'))
    }
  }

  return (
    <>
      <PageActions>
        <Button icon={<ArrowLeftOutlined />} onClick={backToList}>返回列表</Button>
        <Button
          icon={<ReloadOutlined />}
          loading={detailQuery.isFetching}
          onClick={() => detailQuery.refetch()}
        >
          刷新
        </Button>
      </PageActions>

      {detailQuery.error && (
        <Alert
          type="error"
          showIcon
          message="漏洞详情加载失败"
          description={extractErrorMessage(detailQuery.error, '请确认扫描引擎服务已启动')}
          style={{ marginBottom: 16 }}
          action={<Button size="small" onClick={() => detailQuery.refetch()}>重试</Button>}
        />
      )}

      {detailQuery.isLoading && !vuln ? (
        <Card>
          <div style={{ textAlign: 'center', padding: 80 }}>
            <Spin size="large" />
          </div>
        </Card>
      ) : !vuln ? (
        <Card>
          <Empty description="漏洞不存在或已被清理">
            <Button onClick={backToList}>返回列表</Button>
          </Empty>
        </Card>
      ) : (
        <Card
          title={<Text strong>{vuln.type || '漏洞详情'}</Text>}
          extra={<Text copyable className="skx-caption">{vuln.id}</Text>}
        >
          <div className="skx-vuln-detail-head">
            <SeverityTag severity={vuln.severity} />
            <span className="skx-status" style={{ color: statusOf(vuln.status).color }}>
              {statusOf(vuln.status).text}
            </span>
          </div>

          <Descriptions bordered column={2} size="small">
            <Descriptions.Item label="漏洞类型">{vuln.type || '-'}</Descriptions.Item>
            <Descriptions.Item label="CVSS 评分">{vuln.cvss || '-'}</Descriptions.Item>
            <Descriptions.Item label="影响 URL" span={2}>
              <Text code copyable>{vuln.url || '-'}</Text>
            </Descriptions.Item>
            <Descriptions.Item label="HTTP 方法">{vuln.method || 'GET'}</Descriptions.Item>
            <Descriptions.Item label="漏洞参数">{vuln.parameter || '-'}</Descriptions.Item>
            <Descriptions.Item label="置信度">{confidenceOf(vuln.confidence).text}</Descriptions.Item>
            <Descriptions.Item label="CWE 编号">{vuln.cwe_id || vuln.cwe || '-'}</Descriptions.Item>
            <Descriptions.Item label="来源">{vuln.source || 'scan'}</Descriptions.Item>
            <Descriptions.Item label="授权">
              {vuln.authz_id ? <Text code style={{ fontSize: 12 }}>{vuln.authz_id}</Text> : '-'}
            </Descriptions.Item>
            <Descriptions.Item label="任务">
              <Text code style={{ fontSize: 12 }}>{vuln.task_id}</Text>
            </Descriptions.Item>
            <Descriptions.Item label="发现时间">{formatDateTime(vuln.found_at)}</Descriptions.Item>
            {vuln.tags && vuln.tags.length > 0 && (
              <Descriptions.Item label="标签" span={2}>
                <Space size={4} wrap>
                  {vuln.tags.map((tag) => <Tag key={tag}>{tag}</Tag>)}
                </Space>
              </Descriptions.Item>
            )}
          </Descriptions>

          <section className="skx-vuln-detail-section">
            <div className="skx-section-title">处置状态</div>
            <Space wrap style={{ marginTop: 8 }}>
              <Button
                type="primary"
                size="small"
                icon={<ThunderboltOutlined />}
                loading={verifyFinding.isPending}
                disabled={vuln.status === 'fixed' || vuln.status === 'false_positive'}
                onClick={runVerification}
              >
                主动验证
              </Button>
              {[
                { value: 'verified', label: '标记已验证' },
                { value: 'false_positive', label: '标记误报' },
                { value: 'fixed', label: '标记已修复' },
                { value: 'new', label: '重置待验证' },
              ].map((item) => (
                <Button
                  key={item.value}
                  size="small"
                  disabled={vuln.status === item.value}
                  loading={updateStatus.isPending && updateStatus.variables?.status === item.value}
                  onClick={() => changeStatus(item.value)}
                >
                  {item.label}
                </Button>
              ))}
            </Space>
            <Text type="secondary" style={{ fontSize: 12, display: 'block', marginTop: 6 }}>
              主动验证只执行非破坏性检测，要求 finding 已绑定有效授权
            </Text>
          </section>

          <section className="skx-vuln-detail-section">
            <div className="skx-section-title">验证历史</div>
            {verifications.isLoading ? (
              <Text type="secondary">加载中…</Text>
            ) : (verifications.data?.data?.length ?? 0) === 0 ? (
              <Empty description="暂无验证记录" image={Empty.PRESENTED_IMAGE_SIMPLE} />
            ) : (
              <Space direction="vertical" size={8} style={{ width: '100%', marginTop: 8 }}>
                {(verifications.data?.data || []).map((record) => {
                  const meta = VERIFY_META[record.status] || { text: record.status, color: palette.label2 }
                  return (
                    <div
                      key={record.id}
                      style={{ paddingBottom: 8, borderBottom: `1px solid ${palette.separator}` }}
                    >
                      <Space size={6} wrap>
                        <span className="skx-status" style={{ color: meta.color }}>{meta.text}</span>
                        <Tag style={{ margin: 0 }}>{VERIFY_CLASS_LABEL[record.class] || record.class}</Tag>
                        <Text type="secondary" style={{ fontSize: 12 }}>
                          {formatDateTime(record.created_at)}
                        </Text>
                        {record.evidence_ref && (
                          <Button
                            type="link"
                            size="small"
                            onClick={() => record.evidence_ref && downloadEvidence(record.evidence_ref)}
                          >
                            下载证据
                          </Button>
                        )}
                      </Space>
                      <div className="skx-caption" style={{ marginTop: 4 }}>
                        {verificationSummary(record)}
                      </div>
                    </div>
                  )
                })}
              </Space>
            )}
          </section>

          <section className="skx-vuln-detail-section">
            <div className="skx-section-title">Payload 与证据</div>
            {vuln.payload && (
              <>
                <div className="skx-caption" style={{ marginTop: 8 }}>攻击 Payload</div>
                <pre className="skx-pre-dark">{vuln.payload}</pre>
              </>
            )}
            {vuln.evidence && (
              <>
                <div className="skx-caption" style={{ marginTop: 12 }}>漏洞证据</div>
                <pre className="skx-pre">{vuln.evidence}</pre>
              </>
            )}
            {!vuln.payload && !vuln.evidence && (
              <Empty description="无 Payload 和证据数据" image={Empty.PRESENTED_IMAGE_SIMPLE} />
            )}
          </section>

          <section className="skx-vuln-detail-section">
            <div className="skx-section-title">漏洞描述</div>
            <Paragraph style={{ marginTop: 8, whiteSpace: 'pre-wrap' }}>
              {vuln.description || '暂无描述'}
            </Paragraph>
          </section>

          <section className="skx-vuln-detail-section">
            <div className="skx-section-title">修复建议</div>
            <Paragraph style={{ marginTop: 8, whiteSpace: 'pre-wrap' }}>
              {vuln.solution || '暂无修复建议'}
            </Paragraph>
          </section>

          {vuln.reference && vuln.reference.length > 0 && (
            <section className="skx-vuln-detail-section">
              <div className="skx-section-title">参考链接</div>
              <Space direction="vertical" size={4} style={{ marginTop: 8 }}>
                {vuln.reference.map((reference) => (
                  <a key={reference} href={reference} target="_blank" rel="noreferrer">
                    {reference}
                  </a>
                ))}
              </Space>
            </section>
          )}
        </Card>
      )}
    </>
  )
}

export default VulnDetailView
