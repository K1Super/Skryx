import React from 'react'
import { Table } from 'antd'
import type { TableProps } from 'antd/es/table'

/**
 * 统一表格组件：外观由全局设计系统承担（细分割线、左对齐、无斑马纹），
 * 此处只透传 antd Table 的能力，不再注入页面级样式。
 */
const SkxTable = <RecordType extends object = any>(props: TableProps<RecordType>) => {
  return <Table<RecordType> {...props} />
}

export default SkxTable
