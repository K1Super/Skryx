/**
 * TamperLibrary - 75 个 Tamper 脚本浏览
 *
 * 调用 GET /api/sqlmap/metadata/tampers 获取全部 tamper 元数据
 * 左侧：搜索框 + 优先级分组筛选
 * 右侧：选中 tamper 的详细信息卡（描述、示例、源码、复制按钮）
 * 支持多选 → 一键导出 --tamper= 命令字符串
 */

import React, { useState, useEffect, useMemo } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Card, Row, Col, Input, Tag, Button, Space, Empty, Spin, Tooltip,
  Typography, Tree, Statistic, message, Checkbox,
} from 'antd'
import {
  SearchOutlined, CopyOutlined, ThunderboltOutlined,
  CheckCircleOutlined, CodeOutlined, FilterOutlined,
} from '@ant-design/icons'
import request from '../../utils/request'
import {
  TamperInfo, PRIORITY_WEIGHT, PRIORITY_COLOR, SQLMAP_API,
} from './constants'

const { Title, Paragraph, Text } = Typography

// 优先级分组顺序（高 → 低）
const PRIORITY_ORDER = ['HIGHEST', 'HIGHER', 'HIGH', 'NORMAL', 'LOW', 'LOWER', 'LOWEST']

interface TamperLibraryProps {
  /** 多选模式（用于在 NewTask 中嵌入） */
  multiSelect?: boolean
  selected?: string[]
  onSelectedChange?: (selected: string[]) => void
}

export default function TamperLibrary({
  multiSelect = false,
  selected = [],
  onSelectedChange,
}: TamperLibraryProps) {
  const [keyword, setKeyword] = useState('')
  const [activePriority, setActivePriority] = useState<string | null>(null)
  const [selectedTamperState, setSelectedTamper] = useState<TamperInfo | null>(null)
  const [selectedSet, setSelectedSet] = useState<Set<string>>(new Set(selected))

  const tampersQuery = useQuery({
    queryKey: ['sqlmap-tampers'],
    queryFn: () => request.get(SQLMAP_API.TAMPERS) as Promise<{ tampers?: TamperInfo[] }>,
  })
  const tampers = tampersQuery.data?.tampers ?? []
  const loading = tampersQuery.isLoading
  const selectedTamper = selectedTamperState ?? tampers[0] ?? null

  useEffect(() => {
    if (tampersQuery.error) {
      message.error('加载 Tamper 列表失败')
    }
  }, [tampersQuery.error])

  // 按优先级分组
  const byPriority = useMemo(() => {
    const map: Record<string, TamperInfo[]> = {}
    for (const t of tampers) {
      const p = t.priority || 'NORMAL'
      if (!map[p]) map[p] = []
      map[p].push(t)
    }
    // 每个分组内按名称排序
    for (const p of Object.keys(map)) {
      map[p].sort((a, b) => a.name.localeCompare(b.name))
    }
    return map
  }, [tampers])

  // 关键词过滤
  const filtered = useMemo(() => {
    if (!keyword.trim()) return tampers
    const kw = keyword.toLowerCase()
    return tampers.filter(
      (t) =>
        t.name.toLowerCase().includes(kw) ||
        t.description.toLowerCase().includes(kw) ||
        t.priority.toLowerCase().includes(kw)
    )
  }, [tampers, keyword])

  // 优先级分组树形数据
  const treeData = useMemo(() => {
    return PRIORITY_ORDER.filter((p) => byPriority[p]?.length > 0).map((p) => ({
      key: `priority-${p}`,
      title: (
        <Space>
          <Tag style={{ color: PRIORITY_COLOR[p] }}>{p}</Tag>
          <Text type="secondary">({byPriority[p].length})</Text>
        </Space>
      ),
      selectable: false,
      children: byPriority[p]
        .filter((t) => filtered.includes(t))
        .map((t) => ({
          key: `tamper-${t.name}`,
          title: (
            <span>
              <Text style={{ fontWeight: 500 }}>{t.name}</Text>
              <br />
              <Text type="secondary" style={{ fontSize: 11 }}>
                {t.description.slice(0, 60)}
                {t.description.length > 60 ? '...' : ''}
              </Text>
            </span>
          ),
          isLeaf: true,
          tamper: t,
        })),
    }))
  }, [byPriority, filtered])

  const handleCopyName = (name: string) => {
    navigator.clipboard.writeText(name)
    message.success(`已复制: ${name}`)
  }

  const handleCopyTamperFlag = () => {
    const list = Array.from(selectedSet)
    if (list.length === 0) {
      message.warning('请先选择 tamper')
      return
    }
    const flag = `--tamper=${list.join(',')}`
    navigator.clipboard.writeText(flag)
    message.success(`已复制: ${flag}`)
  }

  const handleSelectTamper = (t: TamperInfo, checked?: boolean) => {
    if (multiSelect) {
      const next = new Set(selectedSet)
      if (checked) next.add(t.name)
      else next.delete(t.name)
      setSelectedSet(next)
      onSelectedChange?.(Array.from(next))
    }
    setSelectedTamper(t)
  }

  return (
    <div>
      {/* 顶部统计 + 操作 */}
      <Card size="small" style={{ marginBottom: 12 }}>
        <Row gutter={16} align="middle">
          <Col span={6}>
            <Statistic title="Tamper 总数" value={tampers.length} prefix={<ThunderboltOutlined style={{ color: 'var(--skx-label-2)' }} />} />
          </Col>
          <Col span={6}>
            <Statistic title="优先级分组" value={Object.keys(byPriority).length} />
          </Col>
          <Col span={6}>
            <Statistic title="已选" value={selectedSet.size} />
          </Col>
          <Col span={6} style={{ textAlign: 'right' }}>
            {multiSelect && (
              <Space>
                <Button
                  icon={<CopyOutlined />}
                  onClick={handleCopyTamperFlag}
                  disabled={selectedSet.size === 0}
                  type="primary"
                >
                  复制 --tamper=
                </Button>
              </Space>
            )}
          </Col>
        </Row>
      </Card>

      {loading ? (
        <div style={{ textAlign: 'center', padding: 80 }}>
          <Spin tip="加载 Tamper 列表..." />
        </div>
      ) : (
        <Row gutter={16}>
          {/* 左侧：搜索 + 优先级树 */}
          <Col span={10}>
            <Card
              size="small"
              title={
                <Space>
                  <FilterOutlined />
                  <span>Tamper 列表</span>
                </Space>
              }
              extra={
                activePriority && (
                  <Button size="small" type="link" onClick={() => setActivePriority(null)}>
                    清除筛选
                  </Button>
                )
              }
            >
              <Input
                placeholder="搜索 tamper 名称 / 描述"
                prefix={<SearchOutlined />}
                value={keyword}
                onChange={(e) => setKeyword(e.target.value)}
                style={{ marginBottom: 12 }}
                allowClear
              />
              <div style={{ maxHeight: 600, overflowY: 'auto' }}>
                {treeData.length === 0 ? (
                  <Empty description="无匹配项" image={Empty.PRESENTED_IMAGE_SIMPLE} />
                ) : (
                  <Tree
                    treeData={treeData as any}
                    defaultExpandAll
                    showLine
                    onSelect={(keys, info) => {
                      const node = info.node as any
                      if (node?.tamper) {
                        handleSelectTamper(node.tamper as TamperInfo)
                      }
                    }}
                    selectedKeys={selectedTamper ? [`tamper-${selectedTamper.name}`] : []}
                  />
                )}
              </div>
            </Card>
          </Col>

          {/* 右侧：详情卡 */}
          <Col span={14}>
            <Card
              size="small"
              loading={!selectedTamper}
              title={
                selectedTamper ? (
                  <Space>
                    <CodeOutlined style={{ color: 'var(--skx-label-2)' }} />
                    <Text code>{selectedTamper.name}</Text>
                    <Tag style={{ color: PRIORITY_COLOR[selectedTamper.priority] || 'var(--skx-accent-text)' }}>
                      {selectedTamper.priority}
                    </Tag>
                    {multiSelect && (
                      <Checkbox
                        checked={selectedSet.has(selectedTamper.name)}
                        onChange={(e) => handleSelectTamper(selectedTamper, e.target.checked)}
                      >
                        选用
                      </Checkbox>
                    )}
                  </Space>
                ) : '请选择左侧 Tamper'
              }
              extra={
                selectedTamper && (
                  <Tooltip title="复制文件名">
                    <Button size="small" icon={<CopyOutlined />} aria-label="复制 Tamper 文件名" onClick={() => handleCopyName(selectedTamper.name)} />
                  </Tooltip>
                )
              }
            >
              {selectedTamper && (
                <div>
                  <Paragraph>
                    <Text strong>描述: </Text>
                    <br />
                    <Text>{selectedTamper.description}</Text>
                  </Paragraph>
                  {selectedTamper.example && (
                    <Paragraph>
                      <Text strong>示例: </Text>
                      <pre className="skx-pre" style={{ maxHeight: 160 }}>
                        {selectedTamper.example}
                      </pre>
                    </Paragraph>
                  )}
                  <Paragraph>
                    <Text strong>完整 Docstring: </Text>
                    <pre className="skx-pre-dark" style={{ maxHeight: 300 }}>
                      {selectedTamper.details}
                    </pre>
                  </Paragraph>
                  <Paragraph>
                    <Text strong>源码: </Text>
                    <pre className="skx-pre" style={{ maxHeight: 400 }}>
                      {selectedTamper.source}
                    </pre>
                  </Paragraph>
                </div>
              )}
            </Card>
          </Col>
        </Row>
      )}
    </div>
  )
}
