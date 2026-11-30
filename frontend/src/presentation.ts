import type { Finding, Job, Mode, Repair } from './api'

const sampleNames: Record<string, string> = {
  'hardcoded-credential': '硬编码凭据',
  'sql-injection': 'SQL 注入',
  'path-traversal': '路径遍历',
  'cross-site-scripting': '跨站脚本',
  'command-injection': '操作系统命令注入',
  'unsafe-deserialization': '不安全反序列化',
}

export const configuredSource: Record<Mode, string> = { sast: 'Semgrep', llm: 'LLM', hybrid: 'Semgrep + LLM' }

export function sampleVariant(id: string) {
  if (id.endsWith('-positive')) return '阳性样本'
  if (id.endsWith('-negative')) return '阴性样本'
  return '实例样本'
}

export function sampleLabel(id: string, includeVariant = true) {
  const key = id.replace(/-(positive|negative)$/, '')
  const name = sampleNames[key] ?? key
  return includeVariant && key !== id ? `${name} · ${sampleVariant(id)}` : name
}

export function taskLabel(task: Pick<Job, 'sample_id' | 'upload_name'>) {
  return task.upload_name ?? sampleLabel(task.sample_id)
}

const dateFormat = new Intl.DateTimeFormat('zh-CN', {
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
})

export const timeLabel = (value: string) => dateFormat.format(new Date(value))

const statuses: Record<string, string> = {
  queued: '排队中',
  running: '执行中',
  succeeded: '已完成',
  failed: '失败',
  approved: '已批准',
  rejected: '已拒绝',
  passed: '通过',
  timeout: '超时',
  not_run: '未执行',
  error: '错误',
}
const stages: Record<string, string> = {
  preprocess: '预处理',
  detect: '检测中',
  repair: '生成与验证',
  sast: '静态扫描',
  llm: '模型审查',
  input: '输入检查',
  model: '模型请求',
  candidate: '候选补丁',
  baseline: '业务基线',
  apply: '补丁应用',
  syntax: 'Python 语法',
  static: 'Semgrep 复检',
  behavior: '业务回归',
  protection: '防护断言',
  infrastructure: '验证环境',
  interrupted: '任务中断',
  internal: '内部错误',
}
export const active = (job: Job) => job.status === 'queued' || job.status === 'running'
export const sourcesOf = (finding: Finding) => (finding.sources?.length ? finding.sources : [finding.source])
export const sourceLabel = (source: string) => (source === 'semgrep' ? 'Semgrep' : source === 'llm' ? 'LLM' : source)
export const severityLabel = (severity?: Finding['severity']) =>
  (severity && { critical: '严重', high: '高危', medium: '中危', low: '低危' }[severity]) || '未评级'
export const locationOf = (finding: Pick<Finding, 'path' | 'start_line' | 'end_line'>) =>
  `${finding.path}:${finding.start_line}${
    finding.end_line === finding.start_line ? '' : `–${finding.end_line}`
  }`
export const stageLabel = (value: string | null) => (value ? (stages[value] ?? value) : '')
export const statusLabel = (value: string) => statuses[value] ?? value
export const reviewLabel = (item: Pick<Repair, 'review' | 'status'>) =>
  item.review ? statusLabel(item.review) : item.status === 'succeeded' ? '待审核' : statusLabel(item.status)

export const repairState = (item: Pick<Repair, 'review' | 'status'>) =>
  item.status === 'succeeded' ? item.review ?? 'pending' : item.status

export const findingState = (item: Finding & { latest_repair: Pick<Repair, 'review' | 'status'> | null }) =>
  item.latest_repair ? repairState(item.latest_repair) : item.repairable ? 'open' : 'scan_only'

export const findingStateLabel = (state: string) =>
  ({ open: '待修复', scan_only: '仅检测', pending: '待审核' }[state] ?? statusLabel(state))

export const modeLabels: Record<Mode, string> = { sast: '静态扫描', llm: '模型审查', hybrid: '混合检测' }
