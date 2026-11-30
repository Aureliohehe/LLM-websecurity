<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue'
import {
  ArrowDownToLine,
  ArrowLeft,
  Check,
  ChevronRight,
  CircleAlert,
  CodeXml,
  Download,
  FileCode2,
  GitPullRequest,
  ListChecks,
  LoaderCircle,
  Moon,
  Plus,
  ScanLine,
  Search,
  ShieldCheck,
  Settings,
  Sun,
  X,
} from '@lucide/vue'
import PatchDiff from './PatchDiff.vue'
import FindingEvidence from './FindingEvidence.vue'
import ValidationChecks from './ValidationChecks.vue'
import WorkbenchHome from './WorkbenchHome.vue'
import FindingsCenter from './FindingsCenter.vue'
import PatchesCenter from './PatchesCenter.vue'
import EvaluationPage from './EvaluationPage.vue'
import SettingsPage from './SettingsPage.vue'
import { active, configuredSource, locationOf, reviewLabel, sampleLabel, severityLabel, sourceLabel, sourcesOf, stageLabel, statusLabel, taskLabel, timeLabel } from './presentation'
import {
  api,
  type Decision,
  type Finding,
  type Job,
  type Mode,
  type Repair,
  type RepairDetail,
  type Sample,
  type Scan,
  type Summary,
  type Theme,
  type WorkbenchSettings,
} from './api'

const navigation = [
  { id: 'home', label: '工作台' },
  { id: 'tasks', label: '扫描任务' },
  { id: 'findings', label: '漏洞中心' },
  { id: 'patches', label: '补丁审查' },
  { id: 'evaluation', label: '实验评估' },
] as const
type RootView = typeof navigation[number]['id'] | 'settings'

const modes = [
  { id: 'sast', label: '静态扫描', detail: 'Semgrep 规则', icon: ScanLine },
  { id: 'llm', label: '模型审查', detail: 'LLM 分析', icon: CodeXml },
  { id: 'hybrid', label: '混合检测', detail: '规则与模型融合', icon: GitPullRequest },
] as const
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
const findingId = ref(readFinding(address))
const candidateId = ref(readId('candidate'))
const rootView = ref<RootView>(listView(address))
const view = computed(() => (taskId.value ? 'detail' : rootView.value))
const theme = ref<Theme>('light')
const samples = ref<Sample[]>([])
const sampleId = ref('')
const scanSource = ref<'sample' | 'upload'>('sample')
const uploadFile = ref<File | null>(null)
const uploadInput = ref<HTMLInputElement | null>(null)
const sampleMode = ref<Mode>('hybrid')
const defaultMode = ref<Mode>('hybrid')
const uploadMode = ref<Mode>('sast')
const mode = computed({
  get: () => (scanSource.value === 'upload' ? uploadMode.value : sampleMode.value),
  set: (value: Mode) => {
    const selectedMode = scanSource.value === 'upload' ? uploadMode : sampleMode
    selectedMode.value = value
  },
})
const tasks = ref<Summary[]>([])
const findingsRevision = computed(() => tasks.value.map(
  (task) => [task.id, task.status, task.pending_reviews, task.active_repairs].join(':'),
).join(';'))
const task = ref<Scan | null>(null)
const repair = ref<RepairDetail | null>(null)
const filter = ref(taskFilter(address))
const query = ref('')
const taskModeFilter = ref<Mode | ''>('')
const connection = ref<'loading' | 'online' | 'offline'>('loading')
const busy = ref(false)
const error = ref('')
const scanError = ref('')
const scanDialog = ref<HTMLDialogElement | null>(null)
const pageHeading = ref<HTMLHeadingElement | null>(null)
const editor = ref<'evidence' | 'diff'>(detailView(address, repairId.value))

function listView(params: URLSearchParams): RootView {
  const primary = params.has('task') ? params.get('from') : params.get('view')
  if (primary === 'settings') return primary
  return navigation.find(({ id }) => id === primary)?.id
    ?? (primary === 'history' || params.has('task') ? 'tasks' : 'home')
}

function readFinding(params: URLSearchParams) {
  const value = Number(params.get('finding'))
  return Number.isSafeInteger(value) && value > 0 ? value : 0
}

function detailView(params: URLSearchParams, repair: string) {
  const value = params.get('view')
  return value === 'review' || (value !== 'finding' && repair) ? 'diff' : 'evidence'
}

function taskFilter(params: URLSearchParams) {
  return filters.find(({ id }) => id === params.get('status'))?.id ?? 'all'
}

const modeLabel = (value: Mode) => modes.find((item) => item.id === value)?.label ?? value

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
      (!taskModeFilter.value || item.mode === taskModeFilter.value) &&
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
  if (taskId.value && findingId.value) url.searchParams.set('finding', String(findingId.value))
  else url.searchParams.delete('finding')
  if (rootView.value === 'patches' && candidateId.value) url.searchParams.set('candidate', candidateId.value)
  else url.searchParams.delete('candidate')
  if (taskId.value) {
    url.searchParams.set('view', editor.value === 'diff' ? 'review' : 'finding')
    url.searchParams.set('from', rootView.value)
  } else {
    url.searchParams.delete('from')
    if (rootView.value === 'home') url.searchParams.delete('view')
    else url.searchParams.set('view', rootView.value)
  }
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
  const heading = pageHeading.value ?? document.querySelector<HTMLElement>('#main-content h1')
  heading?.focus({ preventScroll: true })
}

function setFilter(value: string) {
  filter.value = value
  saveAddress()
}

function navigate(destination: RootView, nextFilter = 'all', candidate = '') {
  rootView.value = destination
  if (destination === 'tasks') {
    filter.value = nextFilter
    query.value = ''
    taskModeFilter.value = ''
  }
  selectTask('')
  candidateId.value = candidate
  error.value = ''
  saveAddress(true)
  void refresh()
  void focusHeading()
}

async function openTask(id: string, panel: 'evidence' | 'diff' = 'evidence', finding = 0) {
  selectTask(id, '', panel)
  findingId.value = finding
  error.value = ''
  saveAddress(true)
  await refresh()
  await focusHeading()
}

const openCatalogFinding = (id: string, finding: number) => openTask(id, 'evidence', finding)
const openCandidate = (id: string) => navigate('patches', 'all', id)

function setTheme(value: Theme) {
  theme.value = value
  document.documentElement.dataset.theme = value
  try { localStorage.setItem('security-review-theme', value) } catch { /* Storage is optional. */ }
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
    rootView.value = 'tasks'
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

function openScanDialog(selectedMode = defaultMode.value) {
  scanError.value = ''
  scanSource.value = 'sample'
  sampleMode.value = selectedMode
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
  candidateId.value = readId('candidate', params)
  rootView.value = listView(params)
  filter.value = taskFilter(params)
  selectTask(id, selectedRepair, detailView(params, selectedRepair))
  findingId.value = readFinding(params)
  error.value = ''
  void refresh()
  void focusHeading()
}

onMounted(async () => {
  window.addEventListener('popstate', restorePage)
  try {
    if (localStorage.getItem('security-review-theme') === 'dark') setTheme('dark')
  } catch { /* Use the default theme. */ }
  void api<WorkbenchSettings>('/settings').then((settings) => {
    defaultMode.value = settings.default_mode
  }).catch(() => {})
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
        <button v-for="item in navigation" :key="item.id" class="app-section"
          :aria-current="rootView === item.id ? 'page' : undefined" @click="navigate(item.id)">{{ item.label }}</button>
      </nav>
      <div class="app-tools">
        <span v-if="connection !== 'online'" class="connection" role="status">
          <i aria-hidden="true"></i>{{ connection === 'loading' ? '正在连接' : '服务离线' }}
        </span>
        <button class="app-tool" :aria-label="theme === 'light' ? '切换为深色' : '切换为浅色'"
          :title="theme === 'light' ? '切换为深色' : '切换为浅色'" @click="setTheme(theme === 'light' ? 'dark' : 'light')">
          <Moon v-if="theme === 'light'" :size="17" aria-hidden="true" /><Sun v-else :size="17" aria-hidden="true" />
        </button>
        <button class="app-tool" aria-label="系统设置" title="系统设置"
          :aria-current="view === 'settings' ? 'page' : undefined" @click="navigate('settings')">
          <Settings :size="17" aria-hidden="true" />
        </button>
      </div>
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
      @show-patches="navigate('patches')"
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
          <label class="inline-filter task-mode-filter">检测配置
            <select v-model="taskModeFilter" aria-label="检测配置"><option value="">全部</option>
              <option v-for="item in modes" :key="item.id" :value="item.id">{{ item.label }}</option>
            </select>
          </label>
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
                  <small v-if="item.status === 'running' && item.stage" class="task-status-detail muted">{{ stageLabel(item.stage) }}</small>
                  <small v-if="item.status === 'failed' && item.error" class="task-status-detail muted" :title="item.error">{{ stageLabel(item.stage) }} · {{ item.error }}</small>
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

    <FindingsCenter v-else-if="view === 'findings'" :revision="findingsRevision" @open-task="openCatalogFinding" @open-patch="openCandidate" />
    <PatchesCenter v-else-if="view === 'patches'" :initial-id="candidateId" @open-task="openCatalogFinding" />
    <EvaluationPage v-else-if="view === 'evaluation'" />
    <SettingsPage v-else-if="view === 'settings'" :theme="theme" @theme="setTheme" @saved="defaultMode = $event.default_mode" />

    <template v-else>
      <button class="back-link" @click="navigate(rootView === 'home' ? 'tasks' : rootView, 'all', candidateId)">
        <ArrowLeft :size="15" aria-hidden="true" /> 返回{{ navigation.find((item) => item.id === rootView && item.id !== 'home')?.label ?? '扫描任务' }}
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
            <span v-if="task.metadata?.report_cwes?.length" :title="task.metadata.report_cwes.join(', ')">报告范围 {{ task.metadata.report_cwes.length }} 类 CWE</span>
          </div>
        </div>
        <a v-if="task && !active(task)" class="button" :href="`/api/tasks/${task.id}/report`"
          ><Download :size="15" aria-hidden="true" /> 扫描报告</a
        >
      </header>

      <div v-if="!task || active(task)" class="empty bounded" role="status">
        <LoaderCircle v-if="!error" class="spin" :size="20" aria-hidden="true" />
        <strong>{{
          task ? stageLabel(task.stage) || statusLabel(task.status) : error ? '无法读取扫描详情' : '正在读取扫描详情'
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

          <FindingEvidence v-if="editor === 'evidence'" :finding="selectedFinding" :task-id="task.id"
            :uploaded="!!task.upload_name" :has-patch="!!repair?.patch" @open-patch="openEditor('diff')" />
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

          <ValidationChecks v-if="editor === 'diff'" :attempts="repair?.report?.attempts ?? []" />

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
