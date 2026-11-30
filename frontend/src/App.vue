<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import {
  ArrowDownToLine,
  ArrowLeft,
  Check,
  ChevronDown,
  ChevronRight,
  CircleAlert,
  CodeXml,
  Download,
  FileCode2,
  GitPullRequest,
  ListChecks,
  LoaderCircle,
  Plus,
  ScanLine,
  Search,
  ShieldCheck,
  X,
} from '@lucide/vue'
import PatchDiff from './PatchDiff.vue'
import WorkbenchHome from './WorkbenchHome.vue'
import { configuredSource, sampleLabel, taskLabel, timeLabel } from './presentation'
import {
  api,
  type Decision,
  type Finding,
  type FindingContext,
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
  { id: 'review', label: '待审核' },
  { id: 'succeeded', label: '已完成' },
  { id: 'failed', label: '失败' },
]

const address = new URLSearchParams(window.location.search)
const readId = (key: string, params = address) => params.get(key)?.match(/^[a-f0-9]{32}$/)?.[0] ?? ''
const taskId = ref(readId('task'))
const repairId = ref(readId('repair'))
const findingId = ref(0)
const rootView = ref<'home' | 'tasks'>(listView(address))
const view = computed(() => (taskId.value ? 'detail' : rootView.value))
const samples = ref<Sample[]>([])
const sampleId = ref('')
const scanSource = ref<'sample' | 'upload'>('sample')
const uploadFile = ref<File | null>(null)
const uploadInput = ref<HTMLInputElement | null>(null)
const sampleMode = ref<Mode>('hybrid')
const uploadMode = ref<Mode>('sast')
const mode = computed({
  get: () => (scanSource.value === 'upload' ? uploadMode.value : sampleMode.value),
  set: (value: Mode) => {
    const selectedMode = scanSource.value === 'upload' ? uploadMode : sampleMode
    selectedMode.value = value
  },
})
const tasks = ref<Summary[]>([])
const task = ref<Scan | null>(null)
const repair = ref<RepairDetail | null>(null)
const filter = ref(taskFilter(address))
const query = ref('')
const connection = ref<'loading' | 'online' | 'offline'>('loading')
const busy = ref(false)
const error = ref('')
const scanError = ref('')
const scanDialog = ref<HTMLDialogElement | null>(null)
const pageHeading = ref<HTMLHeadingElement | null>(null)
const editor = ref<'evidence' | 'diff'>(detailView(address, repairId.value))

function listView(params: URLSearchParams) {
  return ['tasks', 'history'].includes(params.get('view') ?? '') ? 'tasks' : 'home'
}

function detailView(params: URLSearchParams, repair: string) {
  const value = params.get('view')
  return value === 'review' || (value !== 'finding' && repair) ? 'diff' : 'evidence'
}

function taskFilter(params: URLSearchParams) {
  return filters.find(({ id }) => id === params.get('status'))?.id ?? 'all'
}

const active = (job: Job) => job.status === 'queued' || job.status === 'running'
const modeLabel = (value: Mode) => modes.find((item) => item.id === value)?.label ?? value
const sourcesOf = (finding: Finding) => (finding.sources?.length ? finding.sources : [finding.source])
const sourceLabel = (source: string) => (source === 'semgrep' ? 'Semgrep' : source === 'llm' ? 'LLM' : source)
const severityLabel = (severity?: Finding['severity']) =>
  (severity && { critical: '严重', high: '高危', medium: '中危', low: '低危' }[severity]) || '未评级'
const locationOf = (finding: Pick<Finding, 'path' | 'start_line' | 'end_line'>) =>
  `${finding.path}:${finding.start_line}${
    finding.end_line === finding.start_line ? '' : `–${finding.end_line}`
  }`
const stageLabel = (value: string | null) => (value ? (stages[value] ?? value) : '')
const statusLabel = (value: string) => statuses[value] ?? value
const reviewLabel = (item: Repair) =>
  item.review ? statusLabel(item.review) : item.status === 'succeeded' ? '待审核' : statusLabel(item.status)

function matchesFilter(item: Summary, value: string) {
  if (value === 'all') return true
  if (value === 'active') return active(item)
  if (value === 'review') return item.pending_reviews > 0
  return item.status === value
}

const filterCounts = computed(() =>
  Object.fromEntries(
    filters.map(({ id }) => [id, tasks.value.filter((item) => matchesFilter(item, id)).length]),
  ),
)
const filteredTasks = computed(() =>
  tasks.value.filter((item) => {
    const search = query.value.trim().toLowerCase()
    return (
      matchesFilter(item, filter.value) &&
      `${taskLabel(item)} ${item.sample_id} ${modeLabel(item.mode)} ${configuredSource[item.mode]} ${item.id}`
        .toLowerCase()
        .includes(search)
    )
  }),
)
const selectedFinding = computed(() => task.value?.findings.find((item) => item.id === findingId.value))
const findingGroups = computed(() => {
  const groups = new Map<string, Finding[]>()
  for (const path of task.value?.scanned_files ?? []) groups.set(path, [])
  for (const finding of task.value?.findings ?? []) {
    const existing = groups.get(finding.path)
    if (existing) existing.push(finding)
    else groups.set(finding.path, [finding])
  }
  return groups
})
const selectedEvidence = computed(() => {
  const finding = selectedFinding.value
  return finding ? sourcesOf(finding).map((source) => ({
    source,
    entries: finding.evidence?.filter((entry) => entry.source === source) ?? [],
  })) : []
})
const contextUrl = computed(() => {
  const scan = task.value
  const finding = selectedFinding.value
  return scan?.id === taskId.value && finding && !scan.upload_name && editor.value === 'evidence'
    ? `/tasks/${scan.id}/findings/${finding.id}/context`
    : ''
})
const codeContext = ref<FindingContext | null>(null)
const loadingContext = ref(false)
watch(contextUrl, async (url, _, onCleanup) => {
  codeContext.value = null
  loadingContext.value = !!url
  if (!url) return
  let current = true
  onCleanup(() => { current = false })
  try {
    const context = await api<FindingContext | null>(url)
    if (current) codeContext.value = context
  } catch {
    // The report still provides the finding location when context is unavailable.
  } finally {
    if (current) loadingContext.value = false
  }
})
const matchingRepairs = computed(
  () => task.value?.repairs.filter((item) => item.finding_id === findingId.value) ?? [],
)
const activeRepair = computed(() => matchingRepairs.value.some(active))

let timer: ReturnType<typeof setTimeout> | undefined
let refreshVersion = 0

function saveAddress(push = false) {
  const url = new URL(window.location.href)
  if (taskId.value) url.searchParams.set('task', taskId.value)
  else url.searchParams.delete('task')
  if (repairId.value) url.searchParams.set('repair', repairId.value)
  else url.searchParams.delete('repair')
  if (taskId.value) url.searchParams.set('view', editor.value === 'diff' ? 'review' : 'finding')
  else if (rootView.value === 'tasks') url.searchParams.set('view', 'tasks')
  else url.searchParams.delete('view')
  if (!taskId.value && rootView.value === 'tasks' && filter.value !== 'all')
    url.searchParams.set('status', filter.value)
  else url.searchParams.delete('status')
  if (push) url.hash = ''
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
    const requestedRepair =
      detail.repairs.find((item) => item.id === repairId.value) ??
      (editor.value === 'diff' && !findingId.value
        ? detail.repairs.find((item) => item.status === 'succeeded' && !item.review)
        : undefined)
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

function selectTask(id: string, selectedRepair = '', panel: 'evidence' | 'diff' = 'evidence') {
  taskId.value = id
  task.value = null
  repairId.value = selectedRepair
  repair.value = null
  findingId.value = 0
  editor.value = panel
}

async function focusHeading() {
  await nextTick()
  window.scrollTo(0, 0)
  const heading = pageHeading.value ?? document.querySelector<HTMLElement>('#workbench-title')
  heading?.focus({ preventScroll: true })
}

function setFilter(value: string) {
  filter.value = value
  saveAddress()
}

function navigate(destination: 'home' | 'tasks', nextFilter = 'all') {
  rootView.value = destination
  if (destination === 'tasks') {
    filter.value = nextFilter
    query.value = ''
  }
  selectTask('')
  error.value = ''
  saveAddress(true)
  void refresh()
  void focusHeading()
}

async function openTask(id: string, panel: 'evidence' | 'diff' = 'evidence') {
  selectTask(id, '', panel)
  error.value = ''
  saveAddress(true)
  await refresh()
  await focusHeading()
}

async function startScan(source: string | File, selectedMode: Mode, fromDialog = false) {
  if (busy.value) return
  scanError.value = ''
  error.value = ''
  busy.value = true
  try {
    let result: Job
    if (typeof source === 'string') {
      result = await api<Job>('/tasks', { sample_id: source, mode: selectedMode })
    } else {
      const form = new FormData()
      form.append('file', source)
      form.append('mode', selectedMode)
      result = await api<Job>('/tasks/upload', form)
      uploadFile.value = null
      if (uploadInput.value) uploadInput.value.value = ''
    }
    if (fromDialog) scanDialog.value?.close()
    selectTask(result.id)
    saveAddress(true)
    await refresh()
    await focusHeading()
  } catch (reason) {
    if (fromDialog) scanError.value = (reason as Error).message
    else error.value = (reason as Error).message
  } finally {
    busy.value = false
  }
}

function openScanDialog(selectedMode?: Mode) {
  scanError.value = ''
  scanSource.value = 'sample'
  if (selectedMode) sampleMode.value = selectedMode
  scanDialog.value?.showModal()
}

function openUploadDialog() {
  scanSource.value = 'upload'
  changeScanSource()
  scanDialog.value?.showModal()
}

function changeScanSource() {
  scanError.value = ''
  uploadMode.value = 'sast'
}

function selectUpload(event: Event) {
  uploadFile.value = (event.target as HTMLInputElement).files?.[0] ?? null
  scanError.value = ''
}

function submitScan() {
  const source = scanSource.value === 'upload' ? uploadFile.value : sampleId.value
  if (source) void startScan(source, mode.value, true)
}

function openEditor(panel: 'evidence' | 'diff') {
  editor.value = panel
  saveAddress(true)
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
    openEditor('diff')
  })
}

function review(decision: Decision) {
  return perform(() => api(`/repairs/${repairId.value}/review`, { decision }, 'PUT'))
}

function restorePage() {
  const params = new URLSearchParams(window.location.search)
  const id = readId('task', params)
  const selectedRepair = readId('repair', params)
  rootView.value = listView(params)
  filter.value = taskFilter(params)
  selectTask(id, selectedRepair, detailView(params, selectedRepair))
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
  <a class="skip-link" href="#main-content">跳到主要内容</a>
  <header class="app-header">
    <div class="app-bar">
      <button class="brand" aria-label="Security Review，返回工作台" @click="navigate('home')">
        <ShieldCheck :size="20" aria-hidden="true" /> <span>Security Review</span>
      </button>
      <span class="header-divider" aria-hidden="true"></span>
      <nav class="app-nav" aria-label="主导航">
        <button
          class="app-section"
          :aria-current="view === 'home' ? 'page' : undefined"
          @click="navigate('home')"
        >
          工作台
        </button>
        <button
          class="app-section"
          :aria-current="view === 'tasks' ? 'page' : undefined"
          @click="navigate('tasks')"
        >
          扫描任务
        </button>
      </nav>
      <span v-if="connection !== 'online'" class="connection" role="status">
        <i aria-hidden="true"></i>{{ connection === 'loading' ? '正在连接' : '服务离线' }}
      </span>
    </div>
  </header>

  <main
    id="main-content"
    tabindex="-1"
    :class="{ 'detail-page': view === 'detail', 'home-page': view === 'home' }"
  >
    <div v-if="error" class="notice failure" role="alert">
      <CircleAlert :size="16" aria-hidden="true" /><span>{{ error }}</span>
      <button class="icon-button" aria-label="关闭提示" @click="error = ''">
        <X :size="16" aria-hidden="true" />
      </button>
    </div>

    <WorkbenchHome
      v-if="view === 'home'"
      :tasks="tasks"
      :samples="samples"
      :connection="connection"
      :busy="busy"
      @configure="openScanDialog"
      @upload="openUploadDialog"
      @quick="startScan($event, 'sast')"
      @show-tasks="navigate('tasks', $event)"
      @open-task="openTask"
    />

    <template v-else-if="view === 'tasks'">
      <header class="page-heading">
        <div>
          <h1 ref="pageHeading" tabindex="-1">扫描任务</h1>
          <p v-if="connection === 'online'">
            <span class="mono">{{ tasks.length }}</span> 项任务
          </p>
        </div>
        <button class="button primary" :disabled="connection === 'offline'" @click="openScanDialog()">
          <Plus :size="16" aria-hidden="true" /> 新建扫描
        </button>
      </header>
      <section class="task-list" aria-label="扫描任务列表">
        <div class="list-toolbar">
          <div class="filters" aria-label="按状态筛选">
            <button
              v-for="item in filters"
              :key="item.id"
              :aria-pressed="item.id === filter"
              @click="setFilter(item.id)"
            >
              {{ item.label
              }}<span v-if="connection === 'online'" class="mono">{{ filterCounts[item.id] }}</span>
            </button>
          </div>
          <label class="search"
            ><Search :size="15" aria-hidden="true" /><span class="sr-only">搜索任务</span
            ><input v-model="query" type="search" placeholder="搜索样本、文件名或任务"
          /></label>
        </div>
        <div v-if="filteredTasks.length" class="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">代码 / 任务</th>
                <th scope="col">扫描状态</th>
                <th scope="col">检测配置</th>
                <th scope="col" title="按 CWE 默认等级取最高值">风险等级</th>
                <th scope="col">发现</th>
                <th scope="col">补丁审核</th>
                <th scope="col">创建时间</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="item in filteredTasks" :key="item.id">
                <td>
                  <button
                    class="task-link"
                    :aria-label="`查看 ${taskLabel(item)}，任务 ${item.id.slice(0, 8)}`"
                    @click="openTask(item.id)"
                  >
                    <FileCode2 :size="16" aria-hidden="true" /><span
                      ><strong>{{ taskLabel(item) }}</strong
                      ><small class="mono">{{ item.id.slice(0, 8) }}</small></span
                    >
                  </button>
                </td>
                <td>
                  <span class="status" :class="item.status">{{ statusLabel(item.status) }}</span>
                </td>
                <td>
                  <span class="mono source-label">{{ configuredSource[item.mode] }}</span>
                </td>
                <td>
                  <span v-if="item.severity" class="severity" :class="item.severity">{{
                    severityLabel(item.severity)
                  }}</span>
                  <span v-else class="muted">{{ item.finding_count ? '未评级' : '—' }}</span>
                </td>
                <td class="mono">
                  <span v-if="item.status === 'succeeded'">{{ item.finding_count }}</span
                  ><span v-else class="muted">—</span>
                </td>
                <td>
                  <span v-if="item.pending_reviews" class="review-count"
                    ><span class="mono">{{ item.pending_reviews }}</span> 待审</span
                  >
                  <span v-if="item.active_repairs" class="muted"
                    >{{ item.pending_reviews ? ' · ' : '' }}修复中</span
                  >
                  <span v-if="!item.pending_reviews && !item.active_repairs" class="muted">—</span>
                </td>
                <td>
                  <time class="mono muted" :datetime="item.created_at">{{ timeLabel(item.created_at) }}</time>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-else class="empty" role="status">
          <ListChecks :size="19" aria-hidden="true" />
          <strong>{{
            tasks.length
              ? '没有匹配的任务'
              : connection === 'loading'
                ? '正在读取任务'
                : connection === 'offline'
                  ? '暂时无法读取任务'
                  : '暂无扫描任务'
          }}</strong>
        </div>
      </section>
    </template>

    <template v-else>
      <button class="back-link" @click="navigate('tasks')">
        <ArrowLeft :size="15" aria-hidden="true" /> 返回扫描任务
      </button>
      <header class="page-heading scan-heading">
        <div>
          <h1 ref="pageHeading" tabindex="-1">{{ task ? taskLabel(task) : '扫描详情' }}</h1>
          <div v-if="task" class="task-meta">
            <span>{{ editor === 'diff' ? '补丁审查' : '漏洞详情' }}</span>
            <span class="status" :class="task.status">{{ statusLabel(task.status) }}</span>
            <span class="mono" :title="task.id">{{ task.id.slice(0, 8) }}</span>
            <span>{{ modeLabel(task.mode) }}</span>
            <time class="mono" :datetime="task.created_at">{{ timeLabel(task.created_at) }}</time>
            <span v-if="task.metadata?.elapsed_ms != null" class="mono"
              >{{ task.metadata.elapsed_ms }} ms</span
            >
          </div>
        </div>
        <a v-if="task && !active(task)" class="button" :href="`/api/tasks/${task.id}/report`"
          ><Download :size="15" aria-hidden="true" /> 扫描报告</a
        >
      </header>

      <div v-if="!task || active(task)" class="empty bounded" role="status">
        <LoaderCircle v-if="!error" class="spin" :size="20" aria-hidden="true" />
        <strong>{{
          task ? statusLabel(task.status) : error ? '无法读取扫描详情' : '正在读取扫描详情'
        }}</strong>
      </div>
      <div v-else-if="task.error" class="notice failure" role="status">
        <CircleAlert :size="16" aria-hidden="true" />{{ stageLabel(task.stage) }} · {{ task.error }}
      </div>
      <div v-else-if="!task.findings.length" class="empty bounded" role="status">
        <ListChecks :size="20" aria-hidden="true" /><strong>未发现告警</strong
        ><span>已扫描 {{ task.scanned_files.length }} 个文件</span>
      </div>

      <div v-else-if="selectedFinding" class="ide">
        <section class="explorer" aria-labelledby="findings-heading">
          <h2 id="findings-heading" class="pane-heading">
            告警资源管理器 <span class="mono">{{ task.findings.length }}</span>
          </h2>
          <div v-for="[path, findings] in findingGroups" :key="path" class="file-group">
            <h3>
              <FileCode2 :size="14" aria-hidden="true" /><span class="mono">{{ path }}</span
              ><span class="mono group-count">{{ findings.length }}</span>
            </h3>
            <button
              v-for="item in findings"
              :key="item.id"
              class="finding"
              :aria-pressed="item.id === findingId"
              @click="selectFinding(item.id)"
            >
              <strong class="mono">{{ item.cwe_id }}</strong
              ><span class="severity" :class="item.severity">{{ severityLabel(item.severity) }}</span>
              <small
                ><span class="mono"
                  >L{{ item.start_line
                  }}<template v-if="item.end_line !== item.start_line">–{{ item.end_line }}</template></span
                ><span>{{ sourcesOf(item).map(sourceLabel).join(' + ') }}</span></small
              >
            </button>
          </div>
        </section>

        <section class="editor" aria-label="告警证据与补丁差异">
          <nav class="editor-tabs" aria-label="编辑区视图">
            <button :aria-pressed="editor === 'evidence'" @click="openEditor('evidence')">
              <FileCode2 :size="15" aria-hidden="true" /> 漏洞详情
            </button>
            <button :aria-pressed="editor === 'diff'" @click="openEditor('diff')">
              <CodeXml :size="15" aria-hidden="true" /> 补丁审查
            </button>
          </nav>
          <div class="editor-location">
            <span class="mono">{{ locationOf(selectedFinding) }}</span
            ><span class="mono muted">{{ selectedFinding.cwe_id }}</span>
          </div>

          <div v-if="editor === 'evidence'" class="evidence">
            <div class="evidence-summary">
              <h2>检测证据</h2>
              <span class="severity" :class="selectedFinding.severity">{{
                severityLabel(selectedFinding.severity)
              }}</span>
            </div>
            <article v-for="{ source, entries } in selectedEvidence" :key="source" class="evidence-source">
              <h3>{{ sourceLabel(source) }}</h3>
              <template v-if="entries.length">
                <div v-for="entry in entries" :key="`${entry.start_line}-${entry.end_line}`" class="evidence-entry">
                  <p class="mono">{{ locationOf({ ...entry, path: selectedFinding.path }) }} · {{ entry.rule_id }}</p>
                  <p>{{ entry.message ?? '本次模型输出未提供可识别的具体依据。' }}</p>
                </div>
              </template>
              <template v-else-if="source === selectedFinding.source">
                <p class="mono">{{ locationOf(selectedFinding) }} · {{ selectedFinding.rule_id }}</p>
                <p>{{ selectedFinding.message }}</p>
              </template>
              <p v-else>当前报告未保存此来源的独立证据。</p>
            </article>
            <div class="evidence-source">
              <h3>代码上下文</h3>
              <ol v-if="codeContext" class="source-context mono" :start="codeContext.start_line">
                <li v-for="(line, index) in codeContext.lines" :key="index"
                  :class="{ 'source-hit': codeContext.start_line + index >= selectedFinding.start_line &&
                    codeContext.start_line + index <= selectedFinding.end_line }">
                  <code>{{ line || ' ' }}</code>
                </li>
              </ol>
              <p v-else-if="loadingContext" role="status">正在读取代码上下文。</p>
              <p v-else-if="task.upload_name">上传任务可通过报告中的文件和行号定位。</p>
              <p v-else>扫描时的代码上下文不可用，仍可按报告中的文件和行号定位。</p>
              <button v-if="repair?.patch" class="text-button" @click="openEditor('diff')">
                查看补丁 Diff <ChevronRight :size="14" aria-hidden="true" />
              </button>
            </div>
          </div>
          <template v-else>
            <PatchDiff v-if="repair?.patch" :patch="repair.patch" />
            <div v-else class="empty" role="status">
              <CodeXml :size="20" aria-hidden="true" /><strong>{{
                repair && active(repair) ? '正在生成候选补丁' : '暂无候选补丁差异'
              }}</strong>
            </div>
          </template>
        </section>

        <aside class="inspector" aria-labelledby="review-heading">
          <h2 id="review-heading" class="pane-heading">{{ editor === 'diff' ? '补丁审核' : '修复状态' }}</h2>
          <section class="inspection-section" aria-label="候选补丁状态">
            <label v-if="matchingRepairs.length > 1" class="repair-history"
              >修复记录
              <select :value="repairId" @change="selectRepair(($event.target as HTMLSelectElement).value)">
                <option v-for="item in matchingRepairs" :key="item.id" :value="item.id">
                  {{ timeLabel(item.created_at) }} · {{ reviewLabel(item) }}
                </option>
              </select>
            </label>
            <p v-if="task.upload_name" class="muted">候选补丁生成仅适用于课程样本。</p>
            <p v-else-if="!selectedFinding.repairable" class="muted">该告警暂无对应的修复验证用例。</p>
            <p v-else-if="repair && active(repair)" class="inline-state" role="status">
              <LoaderCircle :size="15" class="spin" aria-hidden="true" />{{ statusLabel(repair.status) }} ·
              生成或验证补丁
            </p>
            <p v-else-if="repair?.status === 'failed'" class="inline-state" role="status">
              <CircleAlert :size="15" aria-hidden="true" />{{ stageLabel(repair.stage) }} ·
              {{ repair.error ?? '验证失败' }}
            </p>
            <p v-else-if="repair?.status === 'succeeded'" class="inline-state" role="status">
              <component
                :is="repair.review === 'rejected' ? X : Check"
                :size="15"
                aria-hidden="true"
              /><span>{{ repair.review ? reviewLabel(repair) : '验证通过，等待人工审核' }}</span>
            </p>
            <p v-else class="muted">尚未生成候选补丁</p>
            <button
              v-if="
                selectedFinding.repairable &&
                (!repair || repair.status === 'failed' || repair.review === 'rejected')
              "
              class="button primary generate"
              :disabled="busy || activeRepair"
              @click="submitRepair"
            >
              <GitPullRequest :size="15" aria-hidden="true" /> {{ repair ? '重新生成' : '生成补丁' }}
            </button>
            <button
              v-if="editor === 'evidence' && repair"
              class="button generate"
              @click="openEditor('diff')"
            >
              打开补丁审查
            </button>
          </section>

          <section
            v-if="editor === 'diff' && repair?.report?.attempts.length"
            class="inspection-section"
            aria-labelledby="validation-heading"
          >
            <h3 id="validation-heading">验证结果</h3>
            <details
              v-for="attempt in repair.report.attempts"
              :key="attempt.number"
              :open="repair.report.attempts.length === attempt.number"
              class="attempt"
            >
              <summary>
                第 {{ attempt.number }} 次验证
                <span class="status" :class="attempt.status">{{ statusLabel(attempt.status) }}</span
                ><ChevronDown :size="14" aria-hidden="true" />
              </summary>
              <p v-if="attempt.error" class="attempt-error">{{ attempt.error }}</p>
              <ul>
                <li v-for="(check, name) in attempt.checks" :key="name">
                  <span>{{ stageLabel(String(name)) }}</span
                  ><span v-if="check.elapsed_ms != null" class="mono muted">{{ check.elapsed_ms }} ms</span
                  ><span class="status" :class="check.status">{{ statusLabel(check.status) }}</span>
                </li>
              </ul>
            </details>
          </section>

          <section
            v-if="editor === 'diff' && repair && !active(repair)"
            class="inspection-section review-actions"
            aria-label="审核操作"
          >
            <template v-if="repair.status === 'succeeded' && !repair.review">
              <button class="button primary" :disabled="busy" @click="review('approved')">
                <Check :size="15" aria-hidden="true" /> 批准补丁
              </button>
              <button class="button" :disabled="busy" @click="review('rejected')">
                <X :size="15" aria-hidden="true" /> 拒绝
              </button>
            </template>
            <a
              v-if="repair.review === 'approved'"
              class="button primary"
              :href="`/api/repairs/${repair.id}/patch`"
              ><ArrowDownToLine :size="15" aria-hidden="true" /> 下载补丁</a
            >
            <a class="button" :href="`/api/repairs/${repair.id}/report`"
              ><Download :size="15" aria-hidden="true" /> 修复报告</a
            >
          </section>
        </aside>
      </div>
    </template>
  </main>

  <dialog
    ref="scanDialog"
    class="scan-dialog"
    aria-labelledby="scan-heading"
    @cancel="busy && $event.preventDefault()"
  >
    <header>
      <h2 id="scan-heading">新建扫描</h2>
      <button class="icon-button" :disabled="busy" aria-label="关闭" @click="scanDialog?.close()">
        <X :size="18" aria-hidden="true" />
      </button>
    </header>
    <form @submit.prevent="submitScan">
      <div class="dialog-fields">
        <label class="field-label" for="scan-source">代码来源</label>
        <select id="scan-source" v-model="scanSource" :disabled="busy" autofocus @change="changeScanSource">
          <option value="sample">课程样本</option>
          <option value="upload">上传代码</option>
        </select>
        <fieldset v-show="scanSource === 'upload'" :disabled="busy || scanSource !== 'upload'">
          <label class="field-label" for="scan-upload">Python 文件或 ZIP 压缩包</label>
          <input
            id="scan-upload"
            ref="uploadInput"
            type="file"
            accept=".py,.zip"
            aria-describedby="scan-upload-help"
            :required="scanSource === 'upload'"
            @change="selectUpload"
          />
          <p id="scan-upload-help" class="upload-help">
            单个 .py 文件最多 1 MB，ZIP 最多 10 MiB。
          </p>
        </fieldset>
        <fieldset v-if="scanSource === 'sample'" :disabled="busy">
          <label class="field-label" for="sample">课程样本</label>
          <select id="sample" v-model="sampleId" required>
            <option value="" disabled>请选择样本</option>
            <option v-for="item in samples" :key="item.id" :value="item.id">{{ sampleLabel(item.id) }}</option>
          </select>
        </fieldset>
        <fieldset :disabled="busy">
          <legend class="field-label">扫描模式</legend>
          <div class="mode-options">
            <label v-for="item in modes" :key="item.id" class="mode-option"
              ><input v-model="mode" type="radio" name="mode" :value="item.id" /><component
                :is="item.icon"
                :size="16"
                aria-hidden="true"
              /><span
                >{{ item.label }}<small>{{ item.detail }}</small></span
              ></label
            >
          </div>
          <p v-if="scanSource === 'upload' && mode !== 'sast'" class="upload-help" role="status">
            开始扫描后，上传的 Python 源码将发送给配置的模型服务。
          </p>
        </fieldset>
        <p v-if="scanError" class="notice failure" role="alert">{{ scanError }}</p>
      </div>
      <footer>
        <button type="button" class="button" :disabled="busy" @click="scanDialog?.close()">取消</button
        ><button type="submit" class="button primary" :disabled="busy || !(scanSource === 'upload' ? uploadFile : sampleId)">
          <LoaderCircle v-if="busy" class="spin" :size="15" aria-hidden="true" />
          {{ busy && scanSource === 'upload' ? '上传中' : '开始扫描' }}
        </button>
      </footer>
    </form>
  </dialog>
</template>
