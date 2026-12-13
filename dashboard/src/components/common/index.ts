/**
 * 公共组件统一导出
 * 使用：import { SkxTable, StatusTag, SeverityTag, VulnCount, EmptyState, formatDuration, ... } from '@/components/common'
 */
export { default as SkxTable } from './SkxTable'
export { default as StatusTag } from './StatusTag'
export { default as SeverityTag, getMaxSeverity, getSeverityColor } from './SeverityTag'
export type { Severity } from './SeverityTag'
export { default as VulnCount } from './VulnCount'
export { default as EmptyState } from './EmptyState'
export {
  parseGoDuration,
  formatDuration,
  formatDateTime,
} from './format'
