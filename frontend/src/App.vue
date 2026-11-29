<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue'
import {
  ArrowDownToLine,
  ArrowLeft,
  Check,
  ChevronDown,
  ChevronRight,
  CircleAlert,
  ClipboardCheck,
  CodeXml,
  Download,
  FileCode2,
  GitPullRequest,
  History,
  LayoutDashboard,
  ListChecks,
  LoaderCircle,
  Plus,
  ScanLine,
  Search,
  ShieldCheck,
  TriangleAlert,
  X,
} from '@lucide/vue'
import {
  api,
  type Decision,
  type Job,
  type Mode,
  type Repair,
  type RepairDetail,
  type Sample,
  type Scan,
  type Summary,
} from './api'

const modes = [
  { id: 'sast', label: '静态扫描', detail: 'Semgrep 规则', icon: ScanLine },
  { id: 'llm', label: '模型审查', detail: 'LLM 分析', icon: CodeXml },
  { id: 'hybrid', label: '混合检测', detail: '规则与模型融合', icon: GitPullRequest },
] as const
const sampleNames: Record<string, string> = {
  'hardcoded-credential': '硬编码凭据',
  'sql-injection': 'SQL 注入',
  'path-traversal': '路径遍历',
}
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
const filters = [
  { id: 'all', label: '全部' },
  { id: 'active', label: '执行中' },
  { id: 'succeeded', label: '已完成' },
  { id: 'failed', label: '失败' },
]

const address = new URLSearchParams(window.location.search)
const readId = (key: string, params = address) => params.get(key)?.match(/^[a-f0-9]{32}$/)?.[0] ?? ''
const taskId = ref(readId('task'))
const repairId = ref(readId('repair'))
const findingId = ref(0)
const view = ref<'overview' | 'history' | 'detail'>(
  taskId.value ? 'detail' : address.get('view') === 'history' ? 'history' : 'overview',
)
const samples = ref<Sample[]>([])
const sampleId = ref('')
const mode = ref<Mode>('hybrid')
const tasks = ref<Summary[]>([])
const task = ref<Scan | null>(null)
const repair = ref<RepairDetail | null>(null)
const filter = ref('all')
const query = ref('')
const connection = ref<'loading' | 'online' | 'offline'>('loading')
const busy = ref(false)
const error = ref('')
const pageHeading = ref<HTMLHeadingElement | null>(null)

const active = (job: Job) => job.status === 'queued' || job.status === 'running'
const modeLabel = (value: Mode) => modes.find((item) => item.id === value)?.label ?? value
const stageLabel = (value: string | null) => (value ? (stages[value] ?? value) : '')
const statusLabel = (value: string) => statuses[value] ?? value
const reviewLabel = (item: Repair) =>
  item.review ? statusLabel(item.review) : item.status === 'succeeded' ? '待审核' : statusLabel(item.status)
const timeLabel = (value: string) =>
  new Intl.DateTimeFormat('zh-CN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  }).format(new Date(value))

function sampleLabel(id: string) {
  const key = id.replace(/-(positive|negative)$/, '')
  return `${sampleNames[key] ?? key}${id.endsWith('-positive') ? ' · 阳性样本' : id.endsWith('-negative') ? ' · 阴性样本' : ''}`
}

const metrics = computed(() => [
  { label: '扫描任务', count: tasks.value.length, icon: ScanLine },
  {
    label: '累计告警',
    count: tasks.value.reduce((sum, item) => sum + item.finding_count, 0),
    icon: TriangleAlert,
  },
  {
    label: '待审核补丁',
    count: tasks.value.reduce((sum, item) => sum + item.pending_reviews, 0),
    icon: ClipboardCheck,
  },
])
const filteredTasks = computed(() =>
  tasks.value.filter((item) => {
    const matches =
      filter.value === 'all' || (filter.value === 'active' ? active(item) : item.status === filter.value)
    const search = query.value.trim().toLowerCase()
    return (
      matches &&
      `${sampleLabel(item.sample_id)} ${item.sample_id} ${modeLabel(item.mode)} ${item.id}`
        .toLowerCase()
        .includes(search)
    )
  }),
)
const selectedFinding = computed(() => task.value?.findings.find((item) => item.id === findingId.value))
const matchingRepairs = computed(
  () => task.value?.repairs.filter((item) => item.finding_id === findingId.value) ?? [],
)
const activeRepair = computed(() => matchingRepairs.value.some(active))
const patchLines = computed(() => {
  const lines = (repair.value?.patch ?? '').split('\n')
  if (lines.at(-1) === '') lines.pop()
  return lines
})
const historyRows = computed(() =>
  view.value === 'overview' ? tasks.value.slice(0, 5) : filteredTasks.value,
)

let timer: ReturnType<typeof setTimeout> | undefined
let refreshVersion = 0

function saveAddress(push = false) {
  const url = new URL(window.location.href)
  if (taskId.value) url.searchParams.set('task', taskId.value)
  else url.searchParams.delete('task')
  if (repairId.value) url.searchParams.set('repair', repairId.value)
  else url.searchParams.delete('repair')
  if (view.value === 'history') url.searchParams.set('view', 'history')
  else url.searchParams.delete('view')
  if (push && url.href !== window.location.href) window.history.pushState(null, '', url)
  else window.history.replaceState(null, '', url)
}

async function refresh() {
  clearTimeout(timer)
  const version = ++refreshVersion
  let connected = false
  try {
    const latest = await api<Summary[]>('/tasks')
    if (version !== refreshVersion) return
    tasks.value = latest
    connection.value = 'online'
    connected = true
    if (!taskId.value) return
    const detail = await api<Scan>(`/tasks/${taskId.value}`)
    if (version !== refreshVersion) return
    task.value = detail
    const requestedRepair = detail.repairs.find((item) => item.id === repairId.value)
    if (!detail.findings.some((item) => item.id === findingId.value)) {
      findingId.value = requestedRepair?.finding_id ?? detail.findings[0]?.id ?? 0
    }
    const selected =
      requestedRepair?.finding_id === findingId.value ? requestedRepair : matchingRepairs.value[0]
    if (selected) {
      const result = await api<RepairDetail>(`/repairs/${selected.id}`)
      if (version !== refreshVersion) return
      repair.value = result
      repairId.value = result.id
    } else {
      repair.value = null
      repairId.value = ''
    }
    saveAddress()
  } catch (reason) {
    if (version !== refreshVersion) return
    error.value = (reason as Error).message
    if (!connected) connection.value = 'offline'
  } finally {
    if (version === refreshVersion && tasks.value.some((item) => active(item) || item.active_repairs)) {
      timer = setTimeout(refresh, 1100)
    }
  }
}

async function perform(operation: () => Promise<unknown>) {
  if (busy.value) return
  error.value = ''
  busy.value = true
  try {
    await operation()
    await refresh()
  } catch (reason) {
    error.value = (reason as Error).message
  } finally {
    busy.value = false
  }
}

function selectTask(id: string, selectedRepair = '') {
  taskId.value = id
  task.value = null
  repairId.value = selectedRepair
  repair.value = null
  findingId.value = 0
  view.value = 'detail'
}

async function focusHeading() {
  await nextTick()
  window.scrollTo(0, 0)
  pageHeading.value?.focus({ preventScroll: true })
}

function navigate(destination: 'overview' | 'history') {
  if (destination === view.value) return
  selectTask('')
  view.value = destination
  error.value = ''
  saveAddress(true)
  void refresh()
  void focusHeading()
}

async function openTask(id: string) {
  selectTask(id)
  error.value = ''
  saveAddress(true)
  await refresh()
  await focusHeading()
}

async function submitScan() {
  let submitted = false
  await perform(async () => {
    const result = await api<Job>('/tasks', { sample_id: sampleId.value, mode: mode.value })
    selectTask(result.id)
    saveAddress(true)
    submitted = true
  })
  if (submitted) await focusHeading()
}

function selectFinding(id: number) {
  findingId.value = id
  repairId.value = ''
  repair.value = null
  void refresh()
}

function selectRepair(id: string) {
  repairId.value = id
  repair.value = null
  void refresh()
}

function submitRepair() {
  return perform(async () => {
    const result = await api<Repair>(`/tasks/${taskId.value}/repairs`, { finding_id: findingId.value })
    repairId.value = result.id
  })
}

function review(decision: Decision) {
  return perform(() => api(`/repairs/${repairId.value}/review`, { decision }, 'PUT'))
}

function restorePage() {
  const params = new URLSearchParams(window.location.search)
  const id = readId('task', params)
  selectTask(id, readId('repair', params))
  if (!id) view.value = params.get('view') === 'history' ? 'history' : 'overview'
  error.value = ''
  void refresh()
  void focusHeading()
}

onMounted(async () => {
  window.addEventListener('popstate', restorePage)
  try {
    samples.value = await api<Sample[]>('/samples')
    sampleId.value =
      samples.value.find((item) => item.id === 'hardcoded-credential-positive')?.id ??
      samples.value[0]?.id ??
      ''
    await refresh()
  } catch (reason) {
    connection.value = 'offline'
    error.value = (reason as Error).message
  }
})
onUnmounted(() => {
  window.removeEventListener('popstate', restorePage)
  refreshVersion++
  clearTimeout(timer)
})
</script>

<template>
  <div class="shell">
    <a class="skip-link" href="#main-content">跳到主要内容</a>
    <aside class="sidebar">
      <div class="brand">
        <span class="brand-icon"><ShieldCheck :size="22" aria-hidden="true" /></span>
        <div><strong>安全审查</strong><small>LLM Workbench</small></div>
      </div>
      <nav aria-label="工作台导航">
        <button :aria-current="view === 'overview' ? 'page' : undefined" @click="navigate('overview')">
          <LayoutDashboard :size="18" aria-hidden="true" /> 任务总览
        </button>
        <button :aria-current="view === 'history' ? 'page' : undefined" @click="navigate('history')">
          <History :size="18" aria-hidden="true" /> 任务历史
        </button>
      </nav>
    </aside>

    <div class="workspace">
      <header class="topbar">
        <span class="breadcrumbs">
          工作台 <ChevronRight :size="14" aria-hidden="true" />
          <strong>{{ view === 'detail' ? '扫描详情' : view === 'history' ? '任务历史' : '任务总览' }}</strong>
        </span>
        <span class="connection" :class="connection" role="status">
          <i aria-hidden="true"></i>
          {{ connection === 'online' ? '服务已连接' : connection === 'loading' ? '正在连接' : '服务离线' }}
        </span>
      </header>

      <main id="main-content" tabindex="-1">
        <div v-if="error" class="notice failure" role="alert">
          <CircleAlert :size="18" aria-hidden="true" />
          <span>{{ error }}</span>
          <button class="icon-button" aria-label="关闭提示" @click="error = ''">
            <X :size="18" aria-hidden="true" />
          </button>
        </div>

        <template v-if="view === 'detail'">
          <button class="back-link" @click="navigate('history')">
            <ArrowLeft :size="16" aria-hidden="true" /> 返回任务历史
          </button>
          <header class="page-heading detail-heading">
            <div>
              <h1 ref="pageHeading" tabindex="-1">{{ task ? sampleLabel(task.sample_id) : '扫描详情' }}</h1>
              <div v-if="task" class="task-meta">
                <span :class="['badge', task.status]">{{ statusLabel(task.status) }}</span>
                <span>{{ modeLabel(task.mode) }}</span>
                <time :datetime="task.created_at">{{ timeLabel(task.created_at) }}</time>
                <span v-if="task.metadata?.elapsed_ms != null" class="numeric"
                  >{{ task.metadata.elapsed_ms }} ms</span
                >
              </div>
            </div>
            <a v-if="task && !active(task)" class="button secondary" :href="`/api/tasks/${task.id}/report`">
              <Download :size="17" aria-hidden="true" /> 扫描报告
            </a>
          </header>

          <div v-if="!task || active(task)" class="panel empty" role="status">
            <LoaderCircle v-if="!error" class="spin" :size="28" aria-hidden="true" />
            <strong>{{
              task ? statusLabel(task.status) : error ? '无法读取扫描详情' : '正在读取扫描详情'
            }}</strong>
          </div>
          <div v-else-if="task.error" class="notice failure" role="status">
            <CircleAlert :size="19" aria-hidden="true" />
            <span>{{ stageLabel(task.stage) }} · {{ task.error }}</span>
          </div>
          <div v-else-if="!task.findings.length" class="panel empty" role="status">
            <span class="empty-icon"><ShieldCheck :size="24" aria-hidden="true" /></span>
            <strong>未发现告警</strong>
            <span>已扫描 {{ task.scanned_files.length }} 个文件。</span>
          </div>
          <div v-else class="task-body">
            <section class="panel findings" aria-labelledby="findings-heading">
              <div class="section-heading">
                <h2 id="findings-heading">告警</h2>
                <span class="count numeric">{{ task.findings.length }}</span>
              </div>
              <ul>
                <li v-for="item in task.findings" :key="item.id">
                  <button
                    class="finding"
                    :aria-pressed="item.id === findingId"
                    @click="selectFinding(item.id)"
                  >
                    <span class="finding-cwe">{{ item.cwe_id }}</span>
                    <strong
                      >{{ item.path }}:{{ item.start_line
                      }}{{ item.end_line !== item.start_line ? `–${item.end_line}` : '' }}</strong
                    >
                    <small>{{
                      (item.sources ?? [item.source])
                        .map((source) => (source === 'semgrep' ? 'Semgrep' : 'LLM'))
                        .join(' + ')
                    }}</small>
                  </button>
                </li>
              </ul>
            </section>

            <section v-if="selectedFinding" class="panel repair-area" aria-labelledby="repair-heading">
              <div class="section-heading repair-heading">
                <div>
                  <h2 id="repair-heading">补丁审核</h2>
                  <p>{{ selectedFinding.message }}</p>
                </div>
                <button
                  v-if="
                    selectedFinding.repairable &&
                    (!repair || repair.status === 'failed' || repair.review === 'rejected')
                  "
                  class="button primary"
                  :disabled="busy || activeRepair"
                  @click="submitRepair"
                >
                  <GitPullRequest :size="17" aria-hidden="true" /> {{ repair ? '重新生成' : '生成补丁' }}
                </button>
              </div>
              <div class="repair-content">
                <label v-if="matchingRepairs.length > 1" class="repair-history" for="repair-history">
                  修复记录
                  <select
                    id="repair-history"
                    :value="repairId"
                    @change="selectRepair(($event.target as HTMLSelectElement).value)"
                  >
                    <option v-for="item in matchingRepairs" :key="item.id" :value="item.id">
                      {{ timeLabel(item.created_at) }} · {{ reviewLabel(item) }}
                    </option>
                  </select>
                </label>
                <div v-if="!selectedFinding.repairable" class="notice neutral">
                  该告警暂无对应的修复验证用例。
                </div>
                <div v-else-if="repair && active(repair)" class="notice neutral" role="status">
                  <LoaderCircle class="spin" :size="18" aria-hidden="true" />
                  {{ statusLabel(repair.status) }} · 正在生成或验证补丁
                </div>
                <template v-else-if="repair">
                  <div
                    class="notice"
                    :class="
                      repair.status === 'failed'
                        ? 'failure'
                        : repair.review === 'rejected'
                          ? 'neutral'
                          : 'success'
                    "
                    role="status"
                  >
                    <component
                      :is="repair.status === 'failed' ? CircleAlert : ShieldCheck"
                      :size="18"
                      aria-hidden="true"
                    />
                    <span>{{
                      repair.status === 'failed'
                        ? `${stageLabel(repair.stage)} · ${repair.error ?? '验证失败'}`
                        : repair.review
                          ? reviewLabel(repair)
                          : '验证通过，等待人工审核'
                    }}</span>
                  </div>
                  <div class="repair-results" :class="{ 'with-patch': repair.patch }">
                    <div v-if="repair.patch" class="patch">
                      <h3><CodeXml :size="16" aria-hidden="true" /> candidate.patch</h3>
                      <pre
                        aria-label="候选补丁差异"
                        tabindex="0"
                      ><code v-for="(line, index) in patchLines" :key="index" :class="line.startsWith('+++') || line.startsWith('---') || line.startsWith('@@') ? 'context' : line.startsWith('+') ? 'add' : line.startsWith('-') ? 'remove' : ''">{{ line + '\n' }}</code></pre>
                    </div>
                    <div v-if="repair.report?.attempts.length" class="validation">
                      <h3><ListChecks :size="16" aria-hidden="true" /> 验证结果</h3>
                      <details
                        v-for="attempt in repair.report.attempts"
                        :key="attempt.number"
                        :open="repair.report.attempts.length === attempt.number"
                        class="attempt"
                      >
                        <summary>
                          第 {{ attempt.number }} 次验证
                          <span :class="['badge', attempt.status]">{{ statusLabel(attempt.status) }}</span>
                          <ChevronDown :size="15" aria-hidden="true" />
                        </summary>
                        <p v-if="attempt.error">{{ attempt.error }}</p>
                        <ul>
                          <li v-for="(check, name) in attempt.checks" :key="name">
                            <span>{{ stageLabel(String(name)) }}</span>
                            <span v-if="check.elapsed_ms != null" class="numeric"
                              >{{ check.elapsed_ms }} ms</span
                            >
                            <span :class="['badge', check.status]">{{ statusLabel(check.status) }}</span>
                          </li>
                        </ul>
                      </details>
                    </div>
                  </div>
                  <div class="review-actions">
                    <a class="button secondary" :href="`/api/repairs/${repair.id}/report`"
                      ><Download :size="17" aria-hidden="true" /> 修复报告</a
                    >
                    <a
                      v-if="repair.review === 'approved'"
                      class="button primary"
                      :href="`/api/repairs/${repair.id}/patch`"
                      ><ArrowDownToLine :size="17" aria-hidden="true" /> 下载补丁</a
                    >
                    <template v-if="repair.status === 'succeeded' && !repair.review">
                      <button class="button secondary" :disabled="busy" @click="review('rejected')">
                        <X :size="17" aria-hidden="true" /> 拒绝
                      </button>
                      <button class="button primary" :disabled="busy" @click="review('approved')">
                        <Check :size="17" aria-hidden="true" /> 批准补丁
                      </button>
                    </template>
                  </div>
                </template>
                <div v-else class="notice neutral">生成补丁后可查看差异和隔离验证结果。</div>
              </div>
            </section>
          </div>
        </template>

        <template v-else>
          <header class="page-heading">
            <div>
              <h1 ref="pageHeading" tabindex="-1">{{ view === 'overview' ? '代码安全审查' : '任务历史' }}</h1>
              <p>
                {{
                  view === 'overview'
                    ? '扫描 Python 课程样本，验证并审核候选补丁。'
                    : '查询扫描记录，继续审核候选补丁。'
                }}
              </p>
            </div>
          </header>
          <dl v-if="view === 'overview'" class="metrics" aria-label="任务统计">
            <div v-for="metric in metrics" :key="metric.label" class="metric">
              <dt>{{ metric.label }}</dt>
              <dd class="numeric">
                {{ connection === 'online' ? metric.count : '—' }}
                <span class="metric-icon" aria-hidden="true"><component :is="metric.icon" :size="19" /></span>
              </dd>
            </div>
          </dl>

          <div :class="{ 'dashboard-grid': view === 'overview' }">
            <section v-if="view === 'overview'" class="panel setup" aria-labelledby="setup-heading">
              <div class="section-heading">
                <span class="section-icon"><ScanLine :size="19" aria-hidden="true" /></span>
                <h2 id="setup-heading">新建扫描</h2>
              </div>
              <form @submit.prevent="submitScan">
                <label class="field-label" for="sample">课程样本</label>
                <div class="select-wrap">
                  <FileCode2 :size="17" aria-hidden="true" />
                  <select id="sample" v-model="sampleId" required :disabled="!samples.length">
                    <option value="" disabled>请选择样本</option>
                    <option v-for="item in samples" :key="item.id" :value="item.id">
                      {{ sampleLabel(item.id) }}
                    </option>
                  </select>
                  <ChevronDown :size="16" aria-hidden="true" />
                </div>
                <fieldset>
                  <legend class="field-label">扫描模式</legend>
                  <div class="mode-options">
                    <label
                      v-for="item in modes"
                      :key="item.id"
                      class="mode-option"
                      :class="{ selected: mode === item.id }"
                    >
                      <input v-model="mode" type="radio" name="mode" :value="item.id" />
                      <component :is="item.icon" :size="17" aria-hidden="true" />
                      <span
                        >{{ item.label }}<small>{{ item.detail }}</small></span
                      >
                      <span class="radio-mark" aria-hidden="true"></span>
                    </label>
                  </div>
                </fieldset>
                <button class="button primary scan-button" type="submit" :disabled="busy || !sampleId">
                  <LoaderCircle v-if="busy" class="spin" :size="17" aria-hidden="true" />
                  <Plus v-else :size="18" aria-hidden="true" /> 开始扫描
                </button>
              </form>
            </section>

            <section
              class="panel history"
              :class="{ recent: view === 'overview' }"
              aria-labelledby="history-heading"
            >
              <div v-if="view === 'overview'" class="section-heading">
                <span class="section-icon"><History :size="19" aria-hidden="true" /></span>
                <h2 id="history-heading">最近任务</h2>
                <button class="button text-button" @click="navigate('history')">全部任务</button>
              </div>
              <div v-else class="history-tools">
                <h2 id="history-heading" class="sr-only">扫描记录</h2>
                <div class="filters" aria-label="按状态筛选">
                  <button
                    v-for="item in filters"
                    :key="item.id"
                    :aria-pressed="item.id === filter"
                    @click="filter = item.id"
                  >
                    {{ item.label }}
                  </button>
                </div>
                <label class="search">
                  <Search :size="17" aria-hidden="true" />
                  <span class="sr-only">搜索任务</span>
                  <input v-model="query" type="search" placeholder="搜索样本或任务" />
                </label>
              </div>
              <div v-if="historyRows.length" class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">样本</th>
                      <th scope="col">扫描模式</th>
                      <th scope="col">状态</th>
                      <th scope="col">告警</th>
                      <th scope="col">创建时间</th>
                      <th scope="col"><span class="sr-only">操作</span></th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="item in historyRows" :key="item.id">
                      <td>{{ sampleLabel(item.sample_id) }}</td>
                      <td>{{ modeLabel(item.mode) }}</td>
                      <td>
                        <span :class="['badge', item.status]">{{ statusLabel(item.status) }}</span>
                      </td>
                      <td class="numeric">{{ item.status === 'succeeded' ? item.finding_count : '—' }}</td>
                      <td>
                        <time class="numeric" :datetime="item.created_at">{{
                          timeLabel(item.created_at)
                        }}</time>
                      </td>
                      <td>
                        <button class="button text-button" @click="openTask(item.id)">
                          查看<span class="sr-only"> {{ sampleLabel(item.sample_id) }}</span>
                        </button>
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
              <div v-else class="empty" role="status">
                <span class="empty-icon"><ListChecks :size="24" aria-hidden="true" /></span>
                <strong>{{
                  tasks.length
                    ? '没有匹配的任务'
                    : connection === 'loading'
                      ? '正在读取任务'
                      : connection === 'offline'
                        ? '暂时无法读取任务'
                        : '暂无扫描任务'
                }}</strong>
                <span v-if="tasks.length || connection === 'online'">{{
                  tasks.length ? '调整状态筛选或搜索词。' : '发起扫描后，可在这里查看进度。'
                }}</span>
              </div>
            </section>
          </div>
        </template>
      </main>
    </div>
  </div>
</template>
