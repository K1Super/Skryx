/**
 * EnumerationPanel - 枚举结果可视化
 *
 * 从 scan data 中提取以下 content_type：
 *   - BANNER (3)         - 数据库 Banner
 *   - CURRENT_USER (4)   - 当前用户
 *   - CURRENT_DB (5)     - 当前数据库
 *   - HOSTNAME (6)       - 主机名
 *   - IS_DBA (7)         - DBA 检测
 *   - USERS (8)          - 所有用户
 *   - PASSWORDS (9)      - 密码哈希
 *   - PRIVILEGES (10)    - 权限
 *   - ROLES (11)         - 角色
 *   - DBS (12)           - 所有数据库
 *   - TABLES (13)        - 表
 *   - COLUMNS (14)       - 列
 *   - SCHEMA (15)        - Schema
 *   - COUNT (16)         - 行数
 *   - DUMP_TABLE (17)    - Dump 数据
 *   - STATEMENTS (21)    - 语句
 *   - SQL_QUERY (24)     - 自定义 SQL 结果
 */

import React, { useMemo } from 'react'
import {
  Card, Row, Col, Tag, Typography, Empty, Collapse, Tree, Table,
  Descriptions, Alert,
} from 'antd'
import {
  DatabaseOutlined, TableOutlined, ColumnHeightOutlined,
  UserOutlined, KeyOutlined, LockOutlined, CrownOutlined,
  ExportOutlined, FileTextOutlined, CodeOutlined,
} from '@ant-design/icons'

const { Title, Paragraph, Text } = Typography

// content_type 数字常量（与 sqlmap CONTENT_TYPE 对齐）
const CT = {
  BANNER: 3,
  CURRENT_USER: 4,
  CURRENT_DB: 5,
  HOSTNAME: 6,
  IS_DBA: 7,
  USERS: 8,
  PASSWORDS: 9,
  PRIVILEGES: 10,
  ROLES: 11,
  DBS: 12,
  TABLES: 13,
  COLUMNS: 14,
  SCHEMA: 15,
  COUNT: 16,
  DUMP_TABLE: 17,
  STATEMENTS: 21,
  SQL_QUERY: 24,
} as const

interface ScanDataItem {
  status: number
  type: number
  type_name: string
  value: unknown
}

interface EnumerationPanelProps {
  groupedData: Record<number, ScanDataItem[]>
  taskId: string
}

// 简单值提取（BANNER / CURRENT_USER 等）
function getSimpleValue(items: ScanDataItem[] | undefined): string | null {
  if (!items || items.length === 0) return null
  const v = items[items.length - 1].value
  if (typeof v === 'string') return v
  if (Array.isArray(v)) return v.join(', ')
  if (typeof v === 'object' && v !== null) {
    // 兼容 sqlmap 的 {db: '...'} 形式
    const obj = v as Record<string, unknown>
    const firstVal = Object.values(obj)[0]
    if (typeof firstVal === 'string') return firstVal
    return JSON.stringify(v, null, 2)
  }
  return String(v)
}

// DUMP_TABLE 数据适配为 antd Table
function adaptDumpTable(value: unknown): { columns: string[]; rows: Record<string, unknown>[]; count?: number; db?: string; table?: string } {
  if (typeof value !== 'object' || value === null) return { columns: [], rows: [] }
  const v = value as Record<string, unknown>
  const columns: string[] = []
  const rows: Record<string, unknown>[] = []
  const colMap = v.columns as Record<string, unknown[]> | undefined
  if (colMap) {
    Object.keys(colMap).forEach((c) => columns.push(c))
    const maxLen = columns.reduce((m, c) => Math.max(m, colMap[c]?.length || 0), 0)
    for (let i = 0; i < maxLen; i++) {
      const row: Record<string, unknown> = {}
      for (const c of columns) {
        row[c] = colMap[c]?.[i]
      }
      rows.push(row)
    }
  }
  const infos = v as any
  return {
    columns,
    rows,
    count: infos.count,
    db: infos.db,
    table: infos.table,
  }
}

export default function EnumerationPanel({ groupedData, taskId }: EnumerationPanelProps) {
  const banner = getSimpleValue(groupedData[CT.BANNER])
  const currentUser = getSimpleValue(groupedData[CT.CURRENT_USER])
  const currentDb = getSimpleValue(groupedData[CT.CURRENT_DB])
  const hostname = getSimpleValue(groupedData[CT.HOSTNAME])
  const isDba = getSimpleValue(groupedData[CT.IS_DBA])
  const users = (groupedData[CT.USERS]?.[0]?.value as string[]) || []
  const dbs = (groupedData[CT.DBS]?.[0]?.value as string[]) || []

  const dumpTables = (groupedData[CT.DUMP_TABLE] || []).map((item) => adaptDumpTable(item.value))
  const sqlQueryResult = groupedData[CT.SQL_QUERY]?.[0]?.value

  const hasAnyData = useMemo(() => {
    return Object.values(CT).some((t) => groupedData[t]?.length > 0)
  }, [groupedData])

  // DBS → TABLES 树：必须在提前 return 之前调用，保证每次渲染 Hook 顺序一致。
  const dbTree = useMemo(() => {
    const tablesMap = groupedData[CT.TABLES]?.[0]?.value as Record<string, string[]> | undefined
    if (!tablesMap) {
      return dbs.map((db) => ({ key: db, title: db, isLeaf: true }))
    }
    return dbs.map((db) => ({
      key: db,
      title: (
        <span>
          <DatabaseOutlined style={{ color: 'var(--skx-label-2)' }} />
          <Text strong style={{ marginLeft: 4 }}>{db}</Text>
          <Tag color="default" style={{ marginLeft: 8 }}>
            {tablesMap[db]?.length || 0} 表
          </Tag>
        </span>
      ),
      children: (tablesMap[db] || []).map((t) => ({
        key: `${db}.${t}`,
        title: (
          <span>
            <TableOutlined style={{ color: 'var(--skx-label-2)' }} />
            <Text style={{ marginLeft: 4 }}>{t}</Text>
          </span>
        ),
        isLeaf: true,
      })),
    }))
  }, [dbs, groupedData])

  if (!hasAnyData) {
    return (
      <Empty
        description="暂无枚举数据，请确保任务选项中启用了 getBanner / getCurrentUser / getDbs / getTables / dumpTable 等枚举开关"
        image={Empty.PRESENTED_IMAGE_SIMPLE}
        style={{ padding: 40 }}
      />
    )
  }

  return (
    <div>
      {/* 顶部基本信息卡 */}
      <Row gutter={12}>
        <Col xs={12} lg={6}>
          <Card size="small" title={<span><DatabaseOutlined /> Banner</span>}>
            <Text code style={{ fontSize: 11 }}>{banner || '-'}</Text>
          </Card>
        </Col>
        <Col xs={12} lg={6}>
          <Card size="small" title={<span><UserOutlined /> 当前用户</span>}>
            <Text code>{currentUser || '-'}</Text>
          </Card>
        </Col>
        <Col xs={12} lg={6}>
          <Card size="small" title={<span><DatabaseOutlined /> 当前库</span>}>
            <Text code>{currentDb || '-'}</Text>
          </Card>
        </Col>
        <Col xs={12} lg={6}>
          <Card size="small" title={<span><CrownOutlined /> DBA</span>}>
            {isDba ? (
              <Tag color="success">{isDba}</Tag>
            ) : (
              <Tag color="default">-</Tag>
            )}
          </Card>
        </Col>
      </Row>

      {/* 主机名 */}
      {hostname && (
        <Alert
          style={{ marginTop: 12 }}
          type="info"
          message={<span>主机名: <Text code>{hostname}</Text></span>}
          showIcon
        />
      )}

      <Row gutter={12} style={{ marginTop: 12 }}>
        {/* 数据库 → 表 树 */}
        <Col xs={24} lg={10}>
          <Card
            size="small"
            title={<span><DatabaseOutlined /> 数据库与表 ({dbs.length})</span>}
          >
            {dbs.length === 0 ? (
              <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="未获取到数据库列表" />
            ) : (
              <Tree
                treeData={dbTree as any}
                defaultExpandAll
                showLine
                style={{ maxHeight: 400, overflowY: 'auto' }}
              />
            )}
          </Card>
        </Col>

        {/* 用户列表 */}
        <Col xs={24} lg={7}>
          <Card
            size="small"
            title={<span><UserOutlined /> 用户 ({users.length})</span>}
          >
            {users.length === 0 ? (
              <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} />
            ) : (
              <div style={{ maxHeight: 400, overflowY: 'auto' }}>
                {users.map((u) => (
                  <Tag key={u} style={{ margin: 2 }}>{u}</Tag>
                ))}
              </div>
            )}
          </Card>
        </Col>

        {/* 权限与角色 */}
        <Col xs={24} lg={7}>
          <Card size="small" title={<span><LockOutlined /> 权限/角色</span>}>
            <Collapse
              size="small"
              items={[
                {
                  key: 'privs',
                  label: `权限 (${groupedData[CT.PRIVILEGES]?.length || 0})`,
                  children: (
                    <pre style={{ fontSize: 11, maxHeight: 200, overflow: 'auto', margin: 0 }}>
                      {JSON.stringify(groupedData[CT.PRIVILEGES]?.[0]?.value, null, 2)}
                    </pre>
                  ),
                },
                {
                  key: 'roles',
                  label: `角色 (${groupedData[CT.ROLES]?.length || 0})`,
                  children: (
                    <pre style={{ fontSize: 11, maxHeight: 200, overflow: 'auto', margin: 0 }}>
                      {JSON.stringify(groupedData[CT.ROLES]?.[0]?.value, null, 2)}
                    </pre>
                  ),
                },
                {
                  key: 'pwds',
                  label: `密码哈希 (${groupedData[CT.PASSWORDS]?.length || 0})`,
                  children: (
                    <pre style={{ fontSize: 11, maxHeight: 200, overflow: 'auto', margin: 0 }}>
                      {JSON.stringify(groupedData[CT.PASSWORDS]?.[0]?.value, null, 2)}
                    </pre>
                  ),
                },
              ]}
            />
          </Card>
        </Col>
      </Row>

      {/* Dump 表数据 */}
      {dumpTables.length > 0 && (
        <Card
          size="small"
          style={{ marginTop: 12 }}
          title={<span><ExportOutlined /> Dump 表数据 ({dumpTables.length})</span>}
        >
          <Collapse
            items={dumpTables.map((d, i) => ({
              key: i,
              label: (
                <span>
                  <TableOutlined /> {d.db}.{d.table}
                  {d.count !== undefined && <Tag style={{ marginLeft: 8 }}>{d.count} 行</Tag>}
                </span>
              ),
              children: (
                <Table
                  size="small"
                  columns={d.columns.map((c) => ({
                    title: c,
                    dataIndex: c,
                    ellipsis: true,
                    render: (v: unknown) => v === null || v === undefined ? <Text type="secondary">NULL</Text> : String(v),
                  }))}
                  dataSource={d.rows.map((r, idx) => ({ ...r, _key: idx }))}
                  rowKey="_key"
                  pagination={{ pageSize: 10, showSizeChanger: true }}
                  scroll={{ x: 'max-content' }}
                />
              ),
            }))}
          />
        </Card>
      )}

      {/* 自定义 SQL 查询结果 */}
      {sqlQueryResult !== undefined && (
        <Card
          size="small"
          style={{ marginTop: 12 }}
          title={<span><CodeOutlined /> SQL 查询结果</span>}
        >
          <pre className="skx-pre-dark" style={{ maxHeight: 400 }}>
            {typeof sqlQueryResult === 'string' ? sqlQueryResult : JSON.stringify(sqlQueryResult, null, 2)}
          </pre>
        </Card>
      )}
    </div>
  )
}
