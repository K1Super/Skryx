/**
 * 公共格式化工具函数
 * 统一各页面使用，防止重复实现
 */

/**
 * 解析 Go duration 字符串（如 "1h7m3.2207618s"）为毫秒
 * 兼容 ns/us/µs/ms/s/m/h 单位
 */
export const parseGoDuration = (s: string): number => {
  if (!s || typeof s !== 'string') return 0
  let total = 0
  const re = /(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)/g
  let match: RegExpExecArray | null
  while ((match = re.exec(s)) !== null) {
    const val = parseFloat(match[1])
    switch (match[2]) {
      case 'ns': total += val / 1e6; break
      case 'us': case 'µs': total += val / 1000; break
      case 'ms': total += val; break
      case 's': total += val * 1000; break
      case 'm': total += val * 60 * 1000; break
      case 'h': total += val * 3600 * 1000; break
    }
  }
  return total
}

/**
 * 标准化耗时格式化
 * <60秒：XX 秒
 * 1分钟～1小时：XX 分 XX 秒
 * ≥1小时：XX 小时 XX 分 XX 秒
 * 异常：-- 占位
 */
export const formatDuration = (ms: number): string => {
  if (!ms || ms < 0 || !isFinite(ms)) return '--'
  const totalSec = Math.floor(ms / 1000)
  const h = Math.floor(totalSec / 3600)
  const m = Math.floor((totalSec % 3600) / 60)
  const s = totalSec % 60
  if (h > 0) return `${h} 小时 ${m} 分 ${s} 秒`
  if (m > 0) return `${m} 分 ${s} 秒`
  return `${s} 秒`
}

/**
 * 标准化日期时间格式化
 * 输入：ISO 字符串 / 时间戳 / Date
 * 输出：YYYY-MM-DD HH:mm:ss
 */
export const formatDateTime = (input: string | number | Date | undefined | null): string => {
  if (!input) return '--'
  const d = input instanceof Date ? input : new Date(input)
  if (isNaN(d.getTime()) || d.getFullYear() < 1970) return '--'
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}
