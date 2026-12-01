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

export interface CatalogFinding extends Finding {
  task_id: string
  sample_id: string
  upload_name?: string | null
  created_at: string
  latest_repair: Pick<Repair, 'id' | 'status' | 'review'> | null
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
  metadata: {
    elapsed_ms?: number
    model?: string | null
    tokens?: Record<string, number>
    report_cwes?: string[] | null
  } | null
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

export interface CatalogRepair extends Repair {
  finding: Finding | null
}

export interface EvaluationMetrics {
  planned: number
  scored: number
  coverage: number | null
  precision: number | null
  recall: number | null
  f1: number | null
  mean_elapsed_ms: number | null
  token_usage: { total_tokens: { total: number | null; runs: number } }
}

export interface EvaluationCounts {
  TP: number
  FP: number
  TN: number
  FN: number
  failed: number
  total: number
}

export interface EvaluationReport {
  summary: Record<Mode, EvaluationCounts>
  metrics: Record<Mode, EvaluationMetrics>
  by_cwe: Record<Mode, Record<string, EvaluationCounts & EvaluationMetrics>>
  common_success: {
    planned_samples: number
    scored_samples: number
    by_mode: Record<Mode, EvaluationCounts & EvaluationMetrics>
  } | null
}

export interface EvaluationRun {
  id: string
  status: Status
  created_at: string
  finished_at: string | null
  report: EvaluationReport | null
  error: string | null
}

export interface EvaluationArchive {
  detection: EvaluationReport
  repairs: Record<Mode | 'fixed_input', {
    planned: number
    started_repair: number
    generated?: number
    validated: number
    missed: number
    detection_failed: number
    mean_repair_ms: number | null
  }>
}

export type Theme = 'light' | 'dark'

export interface WorkbenchSettings {
  default_mode: Mode
  report_cwes: string[]
  rules: { id: string; cwe_id: string; message: string }[]
  model: {
    base_url: string
    name: string
    max_tokens: number | null
    key_configured: boolean
    source: 'environment' | 'session'
    error: string | null
  }
  scan_timeout: number
  model_timeout: number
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
