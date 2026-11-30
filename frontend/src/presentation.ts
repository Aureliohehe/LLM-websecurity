import type { Job, Mode } from './api'

const sampleNames: Record<string, string> = {
  'hardcoded-credential': '硬编码凭据',
  'sql-injection': 'SQL 注入',
  'path-traversal': '路径遍历',
  'cross-site-scripting': '跨站脚本',
  'command-injection': '操作系统命令注入',
  'unsafe-deserialization': '不安全反序列化',
}

export const configuredSource: Record<Mode, string> = { sast: 'Semgrep', llm: 'LLM', hybrid: 'Semgrep + LLM' }

export function sampleLabel(id: string) {
  const key = id.replace(/-(positive|negative)$/, '')
  const variant = id.endsWith('-positive') ? ' · 阳性样本' : id.endsWith('-negative') ? ' · 阴性样本' : ''
  return `${sampleNames[key] ?? key}${variant}`
}

export function taskLabel(task: Job) {
  return task.upload_name ?? sampleLabel(task.sample_id)
}

const dateFormat = new Intl.DateTimeFormat('zh-CN', {
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
})

export const timeLabel = (value: string) => dateFormat.format(new Date(value))
