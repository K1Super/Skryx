import type { ThemeConfig } from 'antd'

/**
 * 设计令牌唯一来源：Ant Design 主题、图表与业务状态色都从这里取值，
 * 避免各页面重复硬编码十六进制色值导致语义漂移。
 */

export const palette = {
  label: '#1a1a1a',
  label2: '#6b6b6b',
  label3: '#8e8e8e',
  separator: '#e6e6e6',
  separatorStrong: '#d9d9d9',
  fill: '#f2f2f2',
  fill2: '#f7f7f7',
  accent: '#0071ec',
  accentFill: '#0071ec',
  accentText: '#0062ce',
  red: '#c40018',
  redFill: '#d70015',
  orange: '#a34f00',
  amber: '#7a6000',
  green: '#0a7f58',
  purple: '#5e4a8f',
  white: '#ffffff',
} as const

export const fontFamily =
  "-apple-system, BlinkMacSystemFont, 'SF Pro Text', 'Segoe UI', 'PingFang SC', 'Hiragino Sans GB', 'Microsoft YaHei UI', 'Microsoft YaHei', Roboto, 'Helvetica Neue', Arial, sans-serif"

export const fontMono =
  "ui-monospace, 'SF Mono', 'Cascadia Mono', Consolas, 'Liberation Mono', 'Courier New', monospace"

/** 严重等级：文本直陈 + 单一语义色，不使用彩色底块 */
export const severityMeta: Record<string, { text: string; color: string; rank: number }> = {
  critical: { text: '严重', color: palette.red, rank: 5 },
  high: { text: '高危', color: palette.red, rank: 4 },
  medium: { text: '中危', color: palette.orange, rank: 3 },
  low: { text: '低危', color: palette.amber, rank: 2 },
  info: { text: '信息', color: palette.label2, rank: 1 },
}

/** 任务状态：以文字状态呈现，避免药丸式按钮外观 */
export const statusMeta: Record<string, { text: string; color: string }> = {
  running: { text: '扫描中', color: palette.accentText },
  pending: { text: '扫描中', color: palette.accentText },
  completed: { text: '已完成', color: palette.green },
  stopped: { text: '已终止', color: palette.label2 },
  failed: { text: '扫描失败', color: palette.red },
  error: { text: '扫描失败', color: palette.red },
  idle: { text: '空闲', color: palette.label2 },
}

export const antdTheme: ThemeConfig = {
  token: {
    colorPrimary: palette.accent,
    colorInfo: palette.accent,
    colorSuccess: palette.green,
    colorWarning: palette.orange,
    colorError: palette.red,
    colorLink: palette.accentText,
    colorTextBase: palette.label,
    colorText: palette.label,
    colorTextSecondary: palette.label2,
    colorTextTertiary: palette.label2,
    colorTextQuaternary: palette.label3,
    colorBgBase: palette.white,
    colorBgLayout: palette.white,
    colorBgContainer: palette.white,
    colorBgElevated: palette.white,
    colorBorder: palette.separatorStrong,
    colorBorderSecondary: palette.separator,
    colorFill: palette.fill,
    colorFillSecondary: palette.fill,
    colorFillTertiary: palette.fill2,
    colorFillQuaternary: palette.fill2,
    colorFillAlter: palette.fill2,
    colorSplit: palette.separator,
    controlItemBgHover: palette.fill2,
    controlItemBgActive: palette.fill,
    boxShadow: 'none',
    boxShadowSecondary: 'none',
    boxShadowTertiary: 'none',
    fontFamily,
    fontSize: 13,
    fontSizeSM: 12,
    fontSizeLG: 15,
    lineHeight: 1.5,
    borderRadius: 10,
    borderRadiusLG: 14,
    borderRadiusSM: 8,
    controlHeight: 32,
    controlHeightSM: 26,
    controlHeightLG: 38,
    controlOutline: 'rgba(0, 113, 236, 0.14)',
    motionDurationMid: '0.2s',
    wireframe: false,
  },
  components: {
    Button: {
      fontWeight: 500,
      defaultShadow: 'none',
      primaryShadow: 'none',
      dangerShadow: 'none',
      defaultBorderColor: palette.separatorStrong,
      defaultColor: palette.label,
      defaultBg: palette.white,
      textHoverBg: palette.fill,
    },
    Card: {
      headerBg: 'transparent',
      headerFontSize: 15,
      headerHeight: 48,
      bodyPadding: 20,
    },
    Table: {
      headerBg: palette.white,
      headerColor: palette.label2,
      headerSplitColor: 'transparent',
      rowHoverBg: palette.fill2,
      borderColor: palette.separator,
      cellPaddingBlock: 10,
      cellPaddingInline: 12,
      headerBorderRadius: 0,
      footerBg: palette.white,
    },
    Menu: {
      itemBg: 'transparent',
      itemColor: palette.label,
      itemSelectedBg: palette.fill,
      itemSelectedColor: palette.accentText,
      itemHoverBg: palette.fill2,
      itemHoverColor: palette.label,
      itemHeight: 36,
      itemBorderRadius: 8,
      itemMarginBlock: 2,
      itemMarginInline: 0,
      subMenuItemBg: 'transparent',
      iconSize: 15,
    },
    Tabs: {
      inkBarColor: palette.accent,
      itemSelectedColor: palette.label,
      itemColor: palette.label2,
      itemHoverColor: palette.label,
      titleFontSize: 13,
      horizontalItemPadding: '10px 0',
    },
    Tag: {
      defaultBg: palette.fill,
      defaultColor: palette.label2,
      borderRadiusSM: 6,
    },
    Modal: {
      contentBg: palette.white,
      headerBg: palette.white,
      titleFontSize: 15,
    },
    Drawer: {
      colorBgElevated: palette.white,
    },
    Descriptions: {
      labelBg: palette.fill2,
      titleMarginBottom: 12,
    },
    Select: {
      optionSelectedBg: palette.fill,
      optionActiveBg: palette.fill2,
    },
    Segmented: {
      trackBg: palette.fill,
      itemSelectedBg: palette.white,
      itemColor: palette.label2,
      itemSelectedColor: palette.label,
    },
    Progress: {
      defaultColor: palette.accent,
    },
  },
}

/** 图表统一基调：细网格、中性文字、无阴影 */
export const chartPalette = [
  palette.accent,
  palette.label2,
  palette.red,
  palette.orange,
  palette.amber,
  palette.green,
  palette.purple,
]

export const chartBase = {
  color: chartPalette,
  textStyle: { fontFamily, fontSize: 11, color: palette.label2 },
  title: {
    textStyle: { fontFamily, fontSize: 12, fontWeight: 600, color: palette.label },
    subtextStyle: { fontFamily, fontSize: 10, color: palette.label2 },
  },
  tooltip: {
    backgroundColor: palette.white,
    borderColor: palette.separator,
    borderWidth: 1,
    padding: [8, 10],
    textStyle: { fontFamily, color: palette.label, fontSize: 12 },
    extraCssText: 'box-shadow: 0 8px 24px rgba(0,0,0,0.08); border-radius: 10px;',
  },
  legend: {
    textStyle: { fontFamily, color: palette.label2, fontSize: 11 },
    icon: 'roundRect',
    itemWidth: 10,
    itemHeight: 10,
    itemGap: 16,
  },
}

export const chartCategoryAxis = {
  type: 'category' as const,
  axisLine: { lineStyle: { color: palette.separator } },
  axisTick: { show: false },
  axisLabel: { color: palette.label2, fontSize: 11 },
}

export const chartValueAxis = {
  type: 'value' as const,
  axisLine: { show: false },
  axisTick: { show: false },
  axisLabel: { color: palette.label2, fontSize: 11 },
  splitLine: { lineStyle: { color: '#f0f0f0' } },
}

export const chartGrid = { top: 24, bottom: 24, left: 8, right: 12, containLabel: true }
