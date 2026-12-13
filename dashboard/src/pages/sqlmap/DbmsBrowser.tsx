/**
 * DbmsBrowser - 30+ DBMS 插件浏览
 *
 * 调用 GET /api/sqlmap/metadata/dbms 获取所有 DBMS 信息
 * 卡片网格布局：每个 DBMS 一张卡，展示支持的能力（指纹/枚举/文件系统/接管/连接器/语法）
 * 顶部按类别筛选（关系型/嵌入式/列式/云数据库 等）
 */

import React, { useState, useMemo } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Card, Row, Col, Tag, Input, Spin, Empty, Tooltip, Typography,
  Segmented, Statistic, Badge, Space,
} from 'antd'
import {
  SearchOutlined, DatabaseOutlined, CheckCircleOutlined, MinusCircleOutlined,
  AppstoreOutlined,
} from '@ant-design/icons'
import request from '../../utils/request'
import {
  DbmsInfo, DBMS_CATEGORY, SQLMAP_API,
} from './constants'

const { Title, Text } = Typography

// 能力显示配置
const ABILITY_FIELDS: Array<{ key: keyof DbmsInfo; label: string }> = [
  { key: 'has_fingerprint', label: '指纹' },
  { key: 'has_enumeration', label: '枚举' },
  { key: 'has_filesystem', label: '文件系统' },
  { key: 'has_takeover', label: 'OS 接管' },
  { key: 'has_connector', label: '直连' },
  { key: 'has_syntax', label: '语法' },
]

export default function DbmsBrowser() {
  const [keyword, setKeyword] = useState('')
  const [activeCategory, setActiveCategory] = useState<string>('全部')

  const dbmsQuery = useQuery({
    queryKey: ['sqlmap-dbms'],
    queryFn: () => request.get(SQLMAP_API.DBMS) as Promise<{ dbms?: DbmsInfo[] }>,
  })
  const dbmsList = dbmsQuery.data?.dbms ?? []
  const loading = dbmsQuery.isLoading

  // 获取所有类别
  const categories = useMemo(() => {
    const set = new Set<string>()
    for (const d of dbmsList) {
      const c = DBMS_CATEGORY[d.dir]?.category
      if (c) set.add(c)
    }
    return ['全部', ...Array.from(set).sort()]
  }, [dbmsList])

  // 过滤
  const filtered = useMemo(() => {
    return dbmsList.filter((d) => {
      if (activeCategory !== '全部') {
        const c = DBMS_CATEGORY[d.dir]?.category
        if (c !== activeCategory) return false
      }
      if (keyword.trim()) {
        const kw = keyword.toLowerCase()
        if (!d.name.toLowerCase().includes(kw) && !d.dir.toLowerCase().includes(kw)) {
          return false
        }
      }
      return true
    })
  }, [dbmsList, keyword, activeCategory])

  if (loading) {
    return (
      <div style={{ textAlign: 'center', padding: 80 }}>
        <Spin tip="加载 DBMS 列表..." />
      </div>
    )
  }

  return (
    <div>
      {/* 顶部统计 */}
      <Card size="small" style={{ marginBottom: 12 }}>
        <Row gutter={16}>
          <Col span={6}>
            <Statistic title="DBMS 总数" value={dbmsList.length} prefix={<DatabaseOutlined style={{ color: 'var(--skx-label-2)' }} />} />
          </Col>
          <Col span={6}>
            <Statistic title="类别数" value={categories.length - 1} />
          </Col>
          <Col span={6}>
            <Statistic title="完整支持（6 能力）" value={dbmsList.filter((d) =>
              d.has_fingerprint && d.has_enumeration && d.has_filesystem &&
              d.has_takeover && d.has_connector && d.has_syntax
            ).length} />
          </Col>
          <Col span={6}>
            <Statistic title="当前显示" value={filtered.length} />
          </Col>
        </Row>
      </Card>

      {/* 筛选栏 */}
      <Card size="small" style={{ marginBottom: 12 }}>
        <Row gutter={12} align="middle">
          <Col flex="auto">
            <Input
              placeholder="搜索 DBMS 名称"
              prefix={<SearchOutlined />}
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              allowClear
            />
          </Col>
          <Col>
            <Segmented
              options={categories}
              value={activeCategory}
              onChange={(v) => setActiveCategory(v as string)}
            />
          </Col>
        </Row>
      </Card>

      {/* DBMS 卡片网格 */}
      <Row gutter={[12, 12]}>
        {filtered.map((dbms) => {
          const catInfo = DBMS_CATEGORY[dbms.dir]
          const supportedCount = ABILITY_FIELDS.filter((f) => dbms[f.key]).length
          return (
            <Col key={dbms.dir} xs={24} sm={12} md={8} lg={6}>
              <Card
                size="small"
                hoverable
                style={{ height: '100%' }}
                title={
                  <Space direction="vertical" size={0}>
                    <Text strong>{dbms.name}</Text>
                    <Text type="secondary" style={{ fontSize: 11 }}>{dbms.dir}</Text>
                  </Space>
                }
                extra={
                  <Tooltip title={`支持 ${supportedCount}/6 能力`}>
                    <Tag>{supportedCount}/6</Tag>
                  </Tooltip>
                }
              >
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                  {ABILITY_FIELDS.map((f) => (
                    <Tooltip key={f.key} title={`${f.label}: ${dbms[f.key] ? '支持' : '不支持'}`}>
                      <Tag
                        style={{ fontSize: 11, margin: 0 }}
                        icon={dbms[f.key] ? <CheckCircleOutlined /> : <MinusCircleOutlined />}
                      >
                        {f.label}
                      </Tag>
                    </Tooltip>
                  ))}
                </div>
                {catInfo && (
                  <div style={{ marginTop: 8 }}>
                    <Tag style={{ fontSize: 11 }}>{catInfo.category}</Tag>
                  </div>
                )}
              </Card>
            </Col>
          )
        })}
      </Row>

      {!loading && filtered.length === 0 && (
        <Empty description="无匹配的 DBMS" image={Empty.PRESENTED_IMAGE_SIMPLE} style={{ padding: 60 }} />
      )}
    </div>
  )
}
