import React, { useState, useEffect, useRef, useCallback } from 'react'
import { Popover, List, Typography, Button, Empty, Space, Tooltip } from 'antd'
import { BellOutlined, CheckOutlined, ClearOutlined, ReloadOutlined } from '@ant-design/icons'
import { useNavigate } from 'react-router-dom'
import dayjs from 'dayjs'
import relativeTime from 'dayjs/plugin/relativeTime'
import 'dayjs/locale/zh-cn'
import { useScanResults, useScanStatus } from '../hooks/scanQueries'
import { SeverityTag } from './common'
import { palette } from '../lib/design'

dayjs.extend(relativeTime)
dayjs.locale('zh-cn')

const { Text } = Typography

// 通知类型
type NoticeType = 'vuln' | 'scan_start' | 'scan_done' | 'scan_error' | 'engine'

interface Notice {
  id: string
  type: NoticeType
  title: string
  description: string
  url?: string
  severity?: string
  createdAt: number
  read: boolean
}

const STORAGE_KEY = 'skx_notices_v1'
const STORAGE_READ_KEY = 'skx_notices_read_v1'
const MAX_NOTICES = 30

const severityText: Record<string, string> = {
  critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息',
}

// 类型标识点使用语义色，文本同时承担信息表达
const typeColor: Record<NoticeType, string> = {
  vuln: palette.red,
  scan_start: palette.accentText,
  scan_done: palette.green,
  scan_error: palette.orange,
  engine: palette.purple,
}

// 从 localStorage 加载已读 ID 集合
const loadReadSet = (): Set<string> => {
  try {
    const raw = localStorage.getItem(STORAGE_READ_KEY)
    return new Set(raw ? JSON.parse(raw) : [])
  } catch {
    return new Set()
  }
}

const saveReadSet = (set: Set<string>) => {
  try {
    // 只保留最近 200 条避免无限增长
    const arr = Array.from(set).slice(-200)
    localStorage.setItem(STORAGE_READ_KEY, JSON.stringify(arr))
  } catch {
    // ignore
  }
}

const NotificationBell: React.FC = () => {
  const [notices, setNotices] = useState<Notice[]>([])
  const [open, setOpen] = useState(false)
  const navigate = useNavigate()

  const statusQuery = useScanStatus()
  const resultsQuery = useScanResults()
  const loading = statusQuery.isFetching || resultsQuery.isFetching

  // 用 ref 保存上次状态用于对比，避免重渲染
  const lastVulnIds = useRef<Set<string>>(new Set())
  const lastScanStatus = useRef<string>('idle')
  const lastVulnCount = useRef<number>(0)
  const initialized = useRef<boolean>(false)
  const noticeIdCounter = useRef<number>(0)

  // 添加通知
  const addNotice = useCallback((notice: Omit<Notice, 'id' | 'createdAt' | 'read'>) => {
    setNotices((prev) => {
      noticeIdCounter.current += 1
      const id = `n_${Date.now()}_${noticeIdCounter.current}`
      const newNotice: Notice = {
        ...notice,
        id,
        createdAt: Date.now(),
        read: false,
      }
      // 去重：相同 title + url 1 分钟内只保留一条
      const filtered = prev.filter(
        (n) =>
          !(n.title === notice.title &&
            n.url === notice.url &&
            Date.now() - n.createdAt < 60000)
      )
      const next = [newNotice, ...filtered].slice(0, MAX_NOTICES)
      return next
    })
  }, [])

  // 数据变化时生成通知
  useEffect(() => {
    const status = statusQuery.data
    const results = resultsQuery.data
    if (!status || !results) return

    // 首次初始化：只记录当前状态，不生成通知（避免启动时刷屏）
    if (!initialized.current) {
      lastScanStatus.current = status.status
      lastVulnCount.current = status.vulnCount || 0
      lastVulnIds.current = new Set<string>((results.data || []).map((v) => v.id))
      initialized.current = true
      return
    }

    // 1. 检测扫描状态变化
    const prevStatus = lastScanStatus.current
    const currStatus = status.status

    if (prevStatus !== 'running' && currStatus === 'running') {
      addNotice({
        type: 'scan_start',
        title: '扫描任务已启动',
        description: status.currentTask
          ? `目标: ${status.currentTask.target}`
          : '新的扫描任务已开始执行',
        url: status.currentTask?.target,
      })
    } else if (prevStatus === 'running' && currStatus !== 'running') {
      const found = status.vulnCount || 0
      addNotice({
        type: currStatus === 'error' ? 'scan_error' : 'scan_done',
        title: currStatus === 'error' ? '扫描异常终止' : '扫描任务已完成',
        description:
          currStatus === 'error'
            ? '扫描过程中出现错误，请查看日志'
            : `共扫描 ${status.stats?.ScannedURLs || 0} 个URL，发现 ${found} 个漏洞`,
        url: status.currentTask?.target,
      })
    }
    lastScanStatus.current = currStatus

    // 2. 检测新漏洞
    const currentIds = new Set<string>((results.data || []).map((v) => v.id))
    const newVulns = (results.data || []).filter(
      (v) => !lastVulnIds.current.has(v.id),
    )

    if (newVulns.length > 0) {
      newVulns.slice(0, 5).forEach((v) => {
        addNotice({
          type: 'vuln',
          title: `发现${severityText[v.severity] || v.severity || ''}级漏洞`,
          description: `${v.type || '未知类型'} - ${(v.url || '').slice(0, 80)}`,
          url: v.url,
          severity: v.severity,
        })
      })
      if (newVulns.length > 5) {
        addNotice({
          type: 'vuln',
          title: `还有 ${newVulns.length - 5} 个新漏洞`,
          description: '点击查看完整漏洞列表',
        })
      }
    }
    lastVulnIds.current = currentIds
    lastVulnCount.current = status.vulnCount || 0
  }, [statusQuery.data, resultsQuery.data, addNotice])

  // 引擎不可达时，仅在状态翻转时通知一次
  useEffect(() => {
    if (!statusQuery.error && !resultsQuery.error) return
    if (lastScanStatus.current !== 'unreachable') {
      addNotice({
        type: 'engine',
        title: '扫描引擎连接失败',
        description: '请检查扫描引擎服务（端口 8082）是否运行',
      })
      lastScanStatus.current = 'unreachable'
    }
  }, [statusQuery.error, resultsQuery.error, addNotice])

  const refresh = () => {
    statusQuery.refetch()
    resultsQuery.refetch()
  }

  // 初始化已读集合
  const readSet = useRef<Set<string>>(loadReadSet())
  useEffect(() => {
    readSet.current = loadReadSet()
  }, [])

  const unreadCount = notices.filter((n) => !readSet.current.has(n.id)).length

  // 标记单条已读并跳转
  const handleClickNotice = (notice: Notice) => {
    const newSet = new Set(readSet.current)
    newSet.add(notice.id)
    readSet.current = newSet
    saveReadSet(newSet)
    // 触发重新渲染
    setNotices((prev) => [...prev])

    setOpen(false)
    if (notice.type === 'vuln') {
      navigate('/offense/findings')
    } else if (notice.type === 'scan_start' || notice.type === 'scan_done' || notice.type === 'scan_error') {
      navigate('/offense/campaigns')
    } else if (notice.type === 'engine') {
      navigate('/settings')
    }
  }

  // 全部标记已读
  const handleMarkAllRead = () => {
    const newSet = new Set(readSet.current)
    notices.forEach((n) => newSet.add(n.id))
    readSet.current = newSet
    saveReadSet(newSet)
    setNotices((prev) => [...prev])
  }

  // 清空通知
  const handleClear = () => {
    setNotices([])
    // 同时清理已读集合中对应的通知
    const noticeIds = new Set(notices.map((n) => n.id))
    const newSet = new Set<string>()
    Array.from(readSet.current).forEach((id) => {
      if (!noticeIds.has(id)) newSet.add(id)
    })
    readSet.current = newSet
    saveReadSet(newSet)
  }

  // 渲染单条通知
  const renderNotice = (notice: Notice) => {
    const isRead = readSet.current.has(notice.id)
    return (
      <List.Item
        style={{
          padding: '12px 16px',
          cursor: 'pointer',
          background: 'transparent',
          borderBottom: '1px solid var(--skx-separator)',
        }}
        onClick={() => handleClickNotice(notice)}
      >
        <List.Item.Meta
          avatar={
            <span
              style={{
                display: 'inline-block',
                width: 6,
                height: 6,
                borderRadius: '50%',
                background: isRead ? 'transparent' : typeColor[notice.type],
                marginTop: 8,
              }}
            />
          }
          title={
            <Space size={6} wrap>
              <Text strong={!isRead} style={{ fontSize: 13 }}>{notice.title}</Text>
              {notice.severity && <SeverityTag severity={notice.severity} />}
            </Space>
          }
          description={
            <div style={{ fontSize: 12 }}>
              <div style={{ color: 'var(--skx-label-2)', marginBottom: 4 }}>{notice.description}</div>
              <Space size={8} style={{ color: 'var(--skx-label-2)' }}>
                <span>{dayjs(notice.createdAt).fromNow()}</span>
                {notice.url && (
                  <Text code style={{ fontSize: 11 }} ellipsis>
                    {notice.url.length > 40 ? notice.url.slice(0, 40) + '...' : notice.url}
                  </Text>
                )}
              </Space>
            </div>
          }
        />
      </List.Item>
    )
  }

  const content = (
    <div style={{ width: 380, maxHeight: 480, display: 'flex', flexDirection: 'column' }}>
      <div
        style={{
          padding: '12px 16px',
          borderBottom: '1px solid var(--skx-separator)',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          fontSize: 13,
          fontWeight: 600,
        }}
      >
        <span>通知中心</span>
        <Space size={4}>
          <Tooltip title="刷新">
            <Button
              type="text"
              size="small"
              aria-label="刷新通知"
              icon={<ReloadOutlined />}
              onClick={(e) => { e.stopPropagation(); refresh() }}
              loading={loading}
            />
          </Tooltip>
          <Tooltip title="全部已读">
            <Button
              type="text"
              size="small"
              aria-label="全部标记为已读"
              icon={<CheckOutlined />}
              onClick={(e) => { e.stopPropagation(); handleMarkAllRead() }}
              disabled={unreadCount === 0}
            />
          </Tooltip>
          <Tooltip title="清空">
            <Button
              type="text"
              size="small"
              danger
              aria-label="清空通知"
              icon={<ClearOutlined />}
              onClick={(e) => { e.stopPropagation(); handleClear() }}
              disabled={notices.length === 0}
            />
          </Tooltip>
        </Space>
      </div>
      <div style={{ flex: 1, overflow: 'auto' }}>
        {notices.length === 0 ? (
          <div style={{ padding: '40px 0' }}>
            <Empty
              image={Empty.PRESENTED_IMAGE_SIMPLE}
              description="暂无通知"
            />
          </div>
        ) : (
          <List
            dataSource={notices}
            renderItem={renderNotice}
            split={false}
          />
        )}
      </div>
      {notices.length > 0 && (
        <div
          style={{
            padding: '8px 16px',
            borderTop: '1px solid var(--skx-separator)',
            textAlign: 'center',
          }}
        >
          <Text type="secondary" style={{ fontSize: 12 }}>
            共 {notices.length} 条通知，{unreadCount} 条未读
          </Text>
        </div>
      )}
    </div>
  )

  return (
    <Popover
      content={content}
      trigger="click"
      placement="rightBottom"
      open={open}
      onOpenChange={setOpen}
      arrow={false}
      overlayInnerStyle={{ padding: 0 }}
    >
      <button
        type="button"
        className="skx-sidebar-icon"
        title={unreadCount > 0 ? `通知中心 · ${unreadCount} 条未读` : '通知中心'}
        aria-label="通知中心"
      >
        <span className="skx-sidebar-glyph">
          <BellOutlined />
          {unreadCount > 0 && (
            <span className="skx-sidebar-badge">{unreadCount > 99 ? '99+' : unreadCount}</span>
          )}
        </span>
      </button>
    </Popover>
  )
}

export default NotificationBell
