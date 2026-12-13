/**
 * OptionGroup - 通用选项分组渲染器
 *
 * 根据 optiondict 的 datatype 自动选择控件：
 *   string  → Input / Input.TextArea
 *   boolean → Switch
 *   integer → InputNumber
 *   float   → InputNumber (step=0.1)
 *
 * 特殊选项（通过 SPECIAL_CONTROLS 映射）：
 *   technique  → Checkbox.Group
 *   dbms       → Select
 *   os         → Select
 *   tamper     → 多选 Select
 *   method/authType/risk/level/... → Select
 *   textarea   → Input.TextArea
 */

import React, { useMemo } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Input,
  InputNumber,
  Switch,
  Select,
  Checkbox,
  Form,
  Row,
  Col,
  Tooltip,
} from 'antd'
import { InfoCircleOutlined } from '@ant-design/icons'
import request from '../../../utils/request'
import {
  OptionGroup as OptionGroupType,
  OptionSpec,
  SPECIAL_CONTROLS,
  OPTION_LABELS,
  TECHNIQUE_OPTIONS,
  OS_OPTIONS,
  METHOD_OPTIONS,
  AUTH_TYPE_OPTIONS,
  RISK_OPTIONS,
  LEVEL_OPTIONS,
  DUMP_FORMAT_OPTIONS,
  TOR_TYPE_OPTIONS,
  REG_TYPE_OPTIONS,
  VERBOSE_OPTIONS,
  TamperInfo,
} from '../constants'

const { TextArea } = Input

interface OptionGroupProps {
  group: OptionGroupType
  form: ReturnType<typeof Form.useForm>[0]
  /** 当前表单值（用于条件联动） */
  values?: Record<string, unknown>
}

// TamperSelect 异步加载组件
const TamperSelect: React.FC<{ value?: string[]; onChange?: (v: string[]) => void }> = ({ value, onChange }) => {
  const tampersQuery = useQuery({
    queryKey: ['sqlmap-tampers'],
    queryFn: () => request.get('/sqlmap/metadata/tampers') as Promise<{ tampers?: TamperInfo[] }>,
  })
  const options = tampersQuery.data?.tampers ?? []
  return (
    <Select
      mode="multiple"
      allowClear
      showSearch
      placeholder="选择一个或多个 tamper 脚本"
      optionFilterProp="label"
      value={value}
      onChange={onChange}
      options={options.map((t) => ({ label: `${t.name} (${t.priority})`, value: t.name }))}
      optionRender={(option) => {
        const t = option.data as any
        const tamper = options.find((x) => x.name === t.value)
        return (
          <Tooltip title={tamper?.description}>
            <div>
              <div style={{ fontWeight: 600 }}>{t.label}</div>
              {tamper?.description && (
                <div style={{ fontSize: 11, color: 'var(--skx-label-2)', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                  {tamper.description}
                </div>
              )}
            </div>
          </Tooltip>
        )
      }}
    />
  )
}

const OptionGroup: React.FC<OptionGroupProps> = ({ group, form, values }) => {
  const fields = useMemo(() => {
    return group.options.map((opt) => {
      const special = SPECIAL_CONTROLS[opt.name]
      return { opt, special }
    })
  }, [group])

  // 每行 2 列（最后单独占一行的 textarea 除外）
  const rows = useMemo(() => {
    const result: Array<Array<{ opt: OptionSpec; special?: string }>> = []
    let current: Array<{ opt: OptionSpec; special?: string }> = []
    for (const item of fields) {
      // textarea 单独占一行
      if (item.special === 'textarea') {
        if (current.length > 0) {
          result.push(current)
          current = []
        }
        result.push([item])
        continue
      }
      current.push(item)
      if (current.length === 2) {
        result.push(current)
        current = []
      }
    }
    if (current.length > 0) {
      result.push(current)
    }
    return result
  }, [fields])

  const renderControl = (opt: OptionSpec, special?: string) => {
    // 特殊控件优先
    if (special === 'technique') {
      return (
        <Checkbox.Group options={TECHNIQUE_OPTIONS} />
      )
    }
    if (special === 'dbms') {
      // 异步加载 DBMS 列表
      return <DbmsSelect />
    }
    if (special === 'tamper') {
      return <TamperSelect />
    }
    if (special === 'os') {
      return <Select options={OS_OPTIONS} allowClear placeholder="自动检测" />
    }
    if (special === 'method') {
      return <Select options={METHOD_OPTIONS.map((m) => ({ label: m, value: m }))} allowClear placeholder="GET" />
    }
    if (special === 'authType') {
      return <Select options={AUTH_TYPE_OPTIONS} allowClear placeholder="无" />
    }
    if (special === 'risk') {
      return <Select options={RISK_OPTIONS} />
    }
    if (special === 'level') {
      return <Select options={LEVEL_OPTIONS} />
    }
    if (special === 'dumpFormat') {
      return <Select options={DUMP_FORMAT_OPTIONS} allowClear placeholder="CSV" />
    }
    if (special === 'torType') {
      return <Select options={TOR_TYPE_OPTIONS} allowClear placeholder="SOCKS5" />
    }
    if (special === 'regType') {
      return <Select options={REG_TYPE_OPTIONS} />
    }
    if (special === 'verbose') {
      return <Select options={VERBOSE_OPTIONS} />
    }
    if (special === 'textarea') {
      return <TextArea autoSize={{ minRows: 2, maxRows: 8 }} />
    }

    // 按 datatype 默认控件
    switch (opt.datatype) {
      case 'boolean':
        return <Switch />
      case 'integer':
        return <InputNumber style={{ width: '100%' }} />
      case 'float':
        return <InputNumber style={{ width: '100%' }} step={0.1} />
      case 'string':
      default:
        return <Input allowClear />
    }
  }

  return (
    <div style={{ paddingTop: 8 }}>
      {rows.map((row, ri) => (
        <Row key={ri} gutter={16}>
          {row.map(({ opt, special }) => (
            <Col
              key={opt.name}
              xs={24}
              md={special === 'textarea' ? 24 : 12}
              style={{ marginBottom: 8 }}
            >
              <Form.Item
                name={opt.name}
                label={
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                    <span>{OPTION_LABELS[opt.name] || opt.name}</span>
                    <Tooltip title={opt.category ? `分类: ${opt.category} | 类型: ${opt.datatype}` : `名称: ${opt.name} | 类型: ${opt.datatype}`}>
                      <InfoCircleOutlined style={{ color: 'var(--skx-label-3)', fontSize: 12 }} />
                    </Tooltip>
                  </span>
                }
                valuePropName={opt.datatype === 'boolean' ? 'checked' : 'value'}
              >
                {renderControl(opt, special)}
              </Form.Item>
            </Col>
          ))}
        </Row>
      ))}
    </div>
  )
}

// DBMS 异步加载 Select
const DbmsSelect: React.FC = () => {
  const dbmsQuery = useQuery({
    queryKey: ['sqlmap-dbms'],
    queryFn: () => request.get('/sqlmap/metadata/dbms') as Promise<{ dbms?: Array<{ name: string; dir: string }> }>,
  })
  const options = (dbmsQuery.data?.dbms ?? []).map((d) => ({ label: d.name, value: d.dir }))
  return (
    <Select
      showSearch
      allowClear
      placeholder="自动检测"
      optionFilterProp="label"
      options={options}
    />
  )
}

export default OptionGroup
