import React, { useState } from 'react'
import { Button, Card, Descriptions, Drawer, Empty, Select, Space, Tag, Typography } from 'antd'
import { ReloadOutlined } from '@ant-design/icons'
import type { ColumnsType } from 'antd/es/table'
import PageActions from '../../components/PageActions'
import { SkxTable, formatDateTime } from '../../components/common'
import { palette } from '../../lib/design'
import {
  useShieldEvents, useShieldSites, type ShieldEvent,
} from '../../hooks/shieldQueries'

const { Text } = Typography

const ACTION_META: Record<string, { text: string; color: string }> = {
  pass: { text: '通过', color: palette.label2 },
  detected: { text: '命中', color: palette.orange },
  blocked: { text: '阻断', color: palette.red },
  rate_limited: { text: '限速', color: palette.amber },
  error: { text: '异常', color: palette.label2 },
}

/** 防护事件：游标向前翻页查看命中、阻断与限速记录。 */
const ShieldEvents: React.FC = () => {
  const [siteID, setSiteID] = useState<string | undefined>(undefined)
  const [action, setAction] = useState<string | undefined>(undefined)
  const [cursor, setCursor] = useState<{ before?: string; beforeID?: string }>({})
  const [detail, setDetail] = useState<ShieldEvent | null>(null)

  const sitesQuery = useShieldSites(1, 100)
  const query = useShieldEvents({
    siteID, action, before: cursor.before, beforeID: cursor.beforeID, limit: 50,
  })
  const events = query.data?.data || []
  const next = query.data?.next
  const siteNames = new Map((sitesQuery.data?.data || []).map((site) => [site.id, site.name]))

  const resetFilters = (nextSite = siteID, nextAction = action) => {
    setSiteID(nextSite)
    setAction(nextAction)
    setCursor({})
  }

  const columns: ColumnsType<ShieldEvent> = [
    {
      title: '时间', dataIndex: 'occurred_at', key: 'occurred_at', width: 160,
      render: (value: string) => <Text style={{ fontSize: 12 }}>{formatDateTime(value)}</Text>,
    },
    {
      title: '站点', dataIndex: 'site_id', key: 'site_id', width: 140, ellipsis: true,
      render: (value: string) => <Text style={{ fontSize: 12 }}>{siteNames.get(value) || value.slice(0, 8)}</Text>,
    },
    {
      title: '来源', dataIndex: 'client_ip', key: 'client_ip', width: 130,
      render: (value: string) => <Text code style={{ fontSize: 12 }}>{value || '-'}</Text>,
    },
    {
      title: '请求', key: 'request', align: 'left',
      render: (_, event) => (
        <div style={{ minWidth: 0 }}>
          <Space size={6}>
            <Tag style={{ margin: 0 }}>{event.method || 'GET'}</Tag>
            <Text ellipsis={{ tooltip: event.path }} style={{ fontSize: 12 }}>{event.path || '/'}</Text>
          </Space>
          {event.rules.length > 0 && (
            <div className="skx-caption-sm" style={{ marginTop: 2 }}>
              {event.rules.slice(0, 2).map((rule) => `#${rule.rule_id} ${rule.message || ''}`).join(' · ')}
              {event.rules.length > 2 ? ` 等 ${event.rules.length} 条` : ''}
            </div>
          )}
        </div>
      ),
    },
    {
      title: '处置', dataIndex: 'action', key: 'action', width: 90,
      render: (value: string) => {
        const meta = ACTION_META[value] || { text: value, color: palette.label2 }
        return <span className="skx-status" style={{ color: meta.color }}>{meta.text}</span>
      },
    },
    {
      title: '入站分', dataIndex: 'inbound_score', key: 'inbound_score', width: 80,
      render: (value: number, event) => (
        <Text className="skx-num" style={{ fontSize: 12 }}>
          {value || 0}{event.outbound_score ? ` / ${event.outbound_score}` : ''}
        </Text>
      ),
    },
    {
      title: '耗时', dataIndex: 'duration_ms', key: 'duration_ms', width: 80,
      render: (value: number) => <Text style={{ fontSize: 12 }}>{value} ms</Text>,
    },
    {
      title: '操作', key: 'detail', width: 70, fixed: 'right',
      render: (_, event) => <Button type="link" size="small" onClick={() => setDetail(event)}>详情</Button>,
    },
  ]

  return (
    <>
      <PageActions>
        <Select
          allowClear
          placeholder="全部站点"
          style={{ width: 200 }}
          value={siteID}
          onChange={(value) => resetFilters(value, action)}
          options={(sitesQuery.data?.data || []).map((site) => ({ value: site.id, label: site.name }))}
        />
        <Select
          allowClear
          placeholder="全部处置"
          style={{ width: 140 }}
          value={action}
          onChange={(value) => resetFilters(siteID, value)}
          options={Object.entries(ACTION_META).map(([value, meta]) => ({ value, label: meta.text }))}
        />
        <Button icon={<ReloadOutlined />} loading={query.isFetching} onClick={() => query.refetch()}>
          刷新
        </Button>
        <Button disabled={!cursor.before && !cursor.beforeID} onClick={() => setCursor({})}>
          回到最新
        </Button>
        <Button disabled={!next} onClick={() => next && setCursor({ before: next.before, beforeID: next.before_id })}>
          更早记录
        </Button>
      </PageActions>

      <Card>
        {events.length === 0 && !query.isFetching ? (
          <Empty description="暂无防护事件；通过事件按 1% 采样，命中与阻断事件全量保留" />
        ) : (
          <SkxTable
            dataSource={events}
            columns={columns}
            rowKey="id"
            loading={query.isFetching && !query.data}
            pagination={false}
            scroll={{ x: 1020 }}
            size="middle"
            bordered
          />
        )}
      </Card>

      <Drawer
        title="防护事件详情"
        width={720}
        open={Boolean(detail)}
        onClose={() => setDetail(null)}
        destroyOnClose
      >
        {detail && (
          <>
            <Descriptions bordered column={2} size="small">
              <Descriptions.Item label="站点">{siteNames.get(detail.site_id) || detail.site_id}</Descriptions.Item>
              <Descriptions.Item label="处置">
                <Text style={{ color: ACTION_META[detail.action]?.color }}>
                  {ACTION_META[detail.action]?.text || detail.action}
                </Text>
              </Descriptions.Item>
              <Descriptions.Item label="时间">{formatDateTime(detail.occurred_at)}</Descriptions.Item>
              <Descriptions.Item label="来源">{detail.client_ip || '-'}</Descriptions.Item>
              <Descriptions.Item label="请求" span={2}>
                <Text code>{detail.method} {detail.path}</Text>
              </Descriptions.Item>
              <Descriptions.Item label="入站/出站分">
                {detail.inbound_score} / {detail.outbound_score}
              </Descriptions.Item>
              <Descriptions.Item label="耗时">{detail.duration_ms} ms</Descriptions.Item>
              <Descriptions.Item label="请求 ID" span={2}>
                <Text code style={{ fontSize: 12 }}>{detail.request_id || '-'}</Text>
              </Descriptions.Item>
              <Descriptions.Item label="采样">
                {detail.sampled ? `是（${Math.round(detail.sample_rate * 100)}%）` : '否'}
              </Descriptions.Item>
              <Descriptions.Item label="CWE">{detail.cwe?.join(', ') || '-'}</Descriptions.Item>
            </Descriptions>

            <Text strong style={{ display: 'block', margin: '20px 0 8px' }}>
              命中规则（{detail.rules.length}）
            </Text>
            {detail.rules.length === 0 ? (
              <Text type="secondary">无规则命中</Text>
            ) : (
              <Space direction="vertical" size={6} style={{ width: '100%' }}>
                {detail.rules.map((rule) => (
                  <div key={`${rule.rule_id}-${rule.message}`} className="skx-caption">
                    <Text code>#{rule.rule_id}</Text>
                    {rule.severity && <Tag style={{ marginLeft: 6 }}>{rule.severity}</Tag>}
                    <span style={{ marginLeft: 6 }}>{rule.message || '-'}</span>
                    {rule.data && <div style={{ marginTop: 2 }}>匹配数据：{rule.data}</div>}
                  </div>
                ))}
              </Space>
            )}

            <Text strong style={{ display: 'block', margin: '20px 0 8px' }}>事件详情</Text>
            <pre className="skx-pre">{JSON.stringify(detail.detail || {}, null, 2)}</pre>
          </>
        )}
      </Drawer>
    </>
  )
}

export default ShieldEvents
