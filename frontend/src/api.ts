export type Mode = 'sast' | 'llm' | 'hybrid'
export type Status = 'queued' | 'running' | 'succeeded' | 'failed'
export type Decision = 'approved' | 'rejected'
export type Severity = 'critical' | 'high' | 'medium' | 'low'

export interface Sample {
  id: string
  cwe_id: string
}

export interface Job {
  id: string
  sample_id: string
  upload_name?: string | null
  mode: Mode
  status: Status
  created_at: string
  started_at: string | null
  finished_at: string | null
  stage: string | null
  error: string | null
}

export interface Summary extends Job {
  finding_count: number
  severity?: Severity | null
  pending_reviews: number
  active_repairs: number
}

export interface Finding {
  id: number
  cwe_id: string
  path: string
  start_line: number
  end_line: number
  source: string
  sources?: string[]
  evidence?: FindingEvidence[]
  rule_id: string
  severity?: Severity | null
  message: string
  repairable: boolean
}

interface FindingEvidence {
  source: string
  start_line: number
  end_line: number
  rule_id: string
  message?: string
}

export interface FindingContext {
  start_line: number
  lines: string[]
}

export interface Repair extends Job {
  task_id: string
  finding_id: number
  review: Decision | null
  reviewed_at: string | null
}

export interface Scan extends Job {
  findings: Finding[]
  repairs: Repair[]
  scanned_files: string[]
  metadata: { elapsed_ms?: number; model?: string | null; tokens?: Record<string, number> } | null
}

interface Attempt {
  number: number
  status: string
  stage: string
  error?: string
  generation_ms?: number
  checks: Record<string, { status: string; elapsed_ms?: number }>
}

export interface RepairDetail extends Repair {
  patch: string | null
  report: { attempts: Attempt[]; model?: string } | null
}

export async function api<T>(path: string, body?: object, method = 'POST'): Promise<T> {
  const response = await fetch(
    `/api${path}`,
    body && {
      method,
      ...(body instanceof FormData
        ? { body }
        : { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
    },
  )
  if (!response.ok) {
    const error = await response.json().catch(() => null)
    throw new Error(typeof error?.detail === 'string' ? error.detail : `请求失败（HTTP ${response.status}）`)
  }
  return response.json() as Promise<T>
}
