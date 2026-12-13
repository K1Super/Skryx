/**
 * LiveLogViewer - sqlmapapi 日志流式查看器
 *
 * 轮询 GET /api/sqlmap/proxy/scan/<taskid>/log
 * 追加新日志到底部，按级别染色，支持暂停/清空/自动滚动
 */

import React, { useState, useEffect, useRef } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Button, Tag, Space, Tooltip, Empty, Spin } from 'antd'
import {
  PauseCircleOutlined, PlayCircleOutlined, ClearOutlined,
  DownloadOutlined, VerticalAlignBottomOutlined,
} from '@ant-design/icons'
import request from '../../../utils/request'

interface LogEntry {
  time: string
  level: string
  message: string
}

interface LiveLogViewerProps {
  taskId: string
  /** 是否自动轮询（默认 true） */
  autoFetch?: boolean
  /** 轮询间隔（ms，默认 2000） */
  intervalMs?: number
}

// 级别 → 颜色映射（深色日志面板上的可读语义色）
const LEVEL_COLOR: Record<string, string> = {
  INFO: '#7fb4e8',
  WARNING: '#e0a458',
  ERROR: '#f07a7a',
  CRITICAL: '#b99ce8',
  DEBUG: '#9e9e9e',
}

export default function LiveLogViewer({
  taskId,
  autoFetch = true,
  intervalMs = 2000,
}: LiveLogViewerProps) {
  const [logs, setLogs] = useState<LogEntry[]>([])
  const [paused, setPaused] = useState(!autoFetch)
  const [autoScroll, setAutoScroll] = useState(true)
  const containerRef = useRef<HTMLDivElement>(null)

  const logQuery = useQuery({
    queryKey: ['sqlmap-logs', taskId],
    queryFn: () => request.get(
      `/sqlmap/proxy/scan/${taskId}/log`,
    ) as Promise<{ log?: LogEntry[] }>,
    refetchInterval: paused ? false : intervalMs,
    enabled: !paused,
  })
  const loading = logQuery.isFetching

  // 同步最新日志（清空后若数据未变化则保持清空，直到有新日志）
  useEffect(() => {
    if (logQuery.data?.log) {
      setLogs(logQuery.data.log)
    }
  }, [logQuery.data])

  // 自动滚动到底
  useEffect(() => {
    if (autoScroll && containerRef.current) {
      containerRef.current.scrollTop = containerRef.current.scrollHeight
    }
  }, [logs, autoScroll])

  const handleDownload = () => {
    const text = logs.map((l) => `[${l.time}] [${l.level}] ${l.message}`).join('\n')
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `sqlmap-${taskId}.log`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      <div style={{ marginBottom: 8, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <Space>
          <Tag>日志数: {logs.length}</Tag>
          {loading && <Spin size="small" />}
        </Space>
        <Space>
          <Tooltip title={paused ? '继续轮询' : '暂停轮询'}>
            <Button
              size="small"
              icon={paused ? <PlayCircleOutlined /> : <PauseCircleOutlined />}
              onClick={() => setPaused(!paused)}
            >
              {paused ? '继续' : '暂停'}
            </Button>
          </Tooltip>
          <Tooltip title="清空显示">
            <Button size="small" icon={<ClearOutlined />} onClick={() => setLogs([])}>
              清空
            </Button>
          </Tooltip>
          <Tooltip title={autoScroll ? '关闭自动滚动' : '开启自动滚动'}>
            <Button
              size="small"
              type={autoScroll ? 'primary' : 'default'}
              aria-label={autoScroll ? '关闭自动滚动' : '开启自动滚动'}
              icon={<VerticalAlignBottomOutlined />}
              onClick={() => setAutoScroll(!autoScroll)}
            />
          </Tooltip>
          <Tooltip title="下载日志文件">
            <Button size="small" aria-label="下载日志文件" icon={<DownloadOutlined />} onClick={handleDownload} disabled={logs.length === 0} />
          </Tooltip>
        </Space>
      </div>

      <div
        ref={containerRef}
        style={{
          flex: 1,
          overflowY: 'auto',
          background: '#1c1c1e',
          color: '#e6e6e6',
          padding: 12,
          fontFamily: 'var(--skx-font-mono)',
          fontSize: 12,
          lineHeight: 1.6,
          borderRadius: 10,
          border: '1px solid #2c2c2e',
        }}
      >
        {logs.length === 0 ? (
          <Empty
            description={paused ? '已暂停' : '等待日志...'}
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            style={{ marginTop: 60 }}
          />
        ) : (
          logs.map((l, i) => (
            <div key={i} style={{ marginBottom: 2, wordBreak: 'break-all' }}>
              <span style={{ color: '#8e8e8e' }}>[{l.time}]</span>{' '}
              <span style={{ color: LEVEL_COLOR[l.level] || '#999', fontWeight: 'bold' }}>
                [{l.level}]
              </span>{' '}
              <span>{l.message}</span>
            </div>
          ))
        )}
      </div>
    </div>
  )
}
