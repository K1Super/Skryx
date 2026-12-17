/**
 * FilesystemPanel - 文件系统访问结果
 *
 * 从 scan data 中提取：
 *   - FILE_READ (25)  - 已读取的文件内容
 *   - FILE_WRITE (26) - 写入文件确认
 *
 * 提供表单：通过新建子任务执行 fileRead / fileWrite
 */

import React from 'react'
import {
  Card, Row, Col, Typography, Empty, Alert, Tag, Form, Input,
  Button, message, Descriptions, Tooltip, Collapse, Modal,
} from 'antd'
import {
  FolderOpenOutlined, FileTextOutlined, DownloadOutlined,
  ReadOutlined, EditOutlined, CopyOutlined,
} from '@ant-design/icons'
import { useMutation } from '@tanstack/react-query'
import request from '../../utils/request'

const { Title, Paragraph, Text } = Typography
const { TextArea } = Input

const CT_FILE_READ = 25
const CT_FILE_WRITE = 26

interface ScanDataItem {
  status: number
  type: number
  type_name: string
  value: unknown
}

interface FilesystemPanelProps {
  groupedData: Record<number, ScanDataItem[]>
  taskId: string
}

interface FileReadResult {
  path: string
  content: string
}

// 把 sqlmapapi 的 FILE_READ value 适配为标准结构
function adaptFileRead(value: unknown): FileReadResult[] {
  if (!value) return []
  // value 可能是 { "/etc/passwd": "<content>" }
  if (typeof value === 'object' && !Array.isArray(value)) {
    const obj = value as Record<string, unknown>
    return Object.entries(obj).map(([path, content]) => ({
      path,
      content: typeof content === 'string' ? content : JSON.stringify(content, null, 2),
    }))
  }
  if (typeof value === 'string') {
    return [{ path: '(未知路径)', content: value }]
  }
  return []
}

export default function FilesystemPanel({ groupedData, taskId }: FilesystemPanelProps) {
  const fileReads = (groupedData[CT_FILE_READ] || []).flatMap((i) => adaptFileRead(i.value))
  const fileWrites = (groupedData[CT_FILE_WRITE] || []).flatMap((i) => {
    if (typeof i.value === 'string') return [i.value]
    if (Array.isArray(i.value)) return i.value as string[]
    return []
  })

  const [readForm] = Form.useForm()
  const [writeForm] = Form.useForm()

  // 在当前 task 上发起文件读取（通过 /option/<id>/set + 重启）
  // 注：sqlmapapi 一旦扫描完成，再次 set + start 会重新运行；
  // 为简单起见，UI 提示用户：fileRead/fileWrite 需在创建任务时指定，
  // 此处面板主要用于查看已读取的结果。
  const setReadOptionMutation = useMutation({
    mutationFn: async (path: string) => {
      // 设置 fileRead 选项后重启任务
      await request.post(`/sqlmap/proxy/option/${taskId}/set`, { fileRead: path })
      await request.post(`/sqlmap/proxy/scan/${taskId}/start`, {})
    },
    onSuccess: (_, path) => {
      message.success(`已设置 fileRead=${path} 并启动扫描`)
    },
    onError: () => {
      message.error('设置失败')
    },
  })

  const handleSetReadOption = (path: string) => {
    Modal.confirm({
      title: '确认读取目标文件？',
      content: `将设置 fileRead=${path} 并重启该任务，可能在被测主机上读取敏感文件`,
      okText: '确认读取',
      okType: 'danger',
      cancelText: '取消',
      onOk: () => setReadOptionMutation.mutateAsync(path).catch(() => undefined),
    })
  }

  const handleCopy = (content: string) => {
    navigator.clipboard.writeText(content)
    message.success('已复制到剪贴板')
  }

  const handleDownload = (path: string, content: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = path.split('/').pop() || 'file.txt'
    a.click()
    URL.revokeObjectURL(url)
  }

  const isEmpty = fileReads.length === 0 && fileWrites.length === 0

  return (
    <div>
      {/* 提示 */}
      <Alert
        type="info"
        showIcon
        message="文件系统访问结果"
        description="此面板展示任务选项中 fileRead / fileWrite 的执行结果。若要读取新文件，请通过下方表单提交（会重置任务选项并重新启动）。"
        style={{ marginBottom: 12 }}
      />

      {isEmpty && (
        <Empty
          description="暂无文件系统访问数据。请确保任务选项中启用了 fileRead / fileWrite"
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          style={{ padding: 40 }}
        />
      )}

      {/* 已读取的文件 */}
      {fileReads.length > 0 && (
        <Card
          size="small"
          title={<span><ReadOutlined /> 已读取文件 ({fileReads.length})</span>}
          style={{ marginBottom: 12 }}
        >
          <Collapse
            items={fileReads.map((f, i) => ({
              key: i,
              label: (
                <span>
                  <FileTextOutlined style={{ color: 'var(--skx-label-2)' }} />
                  <Text code style={{ marginLeft: 4 }}>{f.path}</Text>
                  <Tag color="default" style={{ marginLeft: 8 }}>{f.content.length} 字节</Tag>
                </span>
              ),
              extra: (
                <>
                  <Tooltip title="复制内容">
                    <Button size="small" aria-label="复制文件内容" icon={<CopyOutlined />} onClick={() => handleCopy(f.content)} />
                  </Tooltip>
                  <Tooltip title="下载文件">
                    <Button size="small" aria-label="下载文件" icon={<DownloadOutlined />} onClick={() => handleDownload(f.path, f.content)} />
                  </Tooltip>
                </>
              ),
              children: (
                <pre className="skx-pre-dark" style={{ maxHeight: 400, color: '#e6e6e6' }}>
                  {f.content}
                </pre>
              ),
            }))}
          />
        </Card>
      )}

      {/* 写入的文件 */}
      {fileWrites.length > 0 && (
        <Card
          size="small"
          title={<span><EditOutlined /> 写入文件确认 ({fileWrites.length})</span>}
          style={{ marginBottom: 12 }}
        >
          {fileWrites.map((w, i) => (
            <Tag key={i} style={{ marginBottom: 4 }} icon={<FileTextOutlined />}>{w}</Tag>
          ))}
        </Card>
      )}

      {/* 发起新的文件读取 */}
      <Card
        size="small"
        title={<span><FolderOpenOutlined /> 发起文件读取（重置任务选项）</span>}
      >
        <Form
          form={readForm}
          layout="inline"
          onFinish={(vals) => handleSetReadOption(vals.path)}
        >
          <Form.Item
            name="path"
            label="目标文件路径"
            rules={[{ required: true, message: '请输入路径' }]}
            style={{ flex: 1, marginRight: 8 }}
          >
            <Input placeholder="/etc/passwd 或 C:\\Windows\\win.ini" />
          </Form.Item>
          <Form.Item>
            <Button
              type="primary"
              htmlType="submit"
              icon={<ReadOutlined />}
              loading={setReadOptionMutation.isPending}
            >
              读取
            </Button>
          </Form.Item>
        </Form>
      </Card>
    </div>
  )
}
