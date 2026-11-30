<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import {
  ArrowDownToLine, ChevronLeft, ChevronRight, CircleAlert, Clock3, FileCode2,
  GitPullRequest, ListChecks, LoaderCircle, MoreHorizontal, Plus, Search, X,
} from '@lucide/vue'
import { api, type Mode, type Sample, type Scan, type Summary } from './api'
import { active, configuredSource, modeLabels, sampleLabel, sampleVariant, severityLabel, stageLabel, statusLabel, taskLabel, timeLabel } from './presentation'
import { taskFilters } from './task-filters'
import './scan-tasks.css'

const props = defineProps<{
  tasks: Summary[]
  samples: Sample[]
  connection: 'loading' | 'online' | 'offline'
  filter: string
}>()
const emit = defineEmits<{
  filter: [value: string]
  create: []
  openTask: [id: string]
  openPatch: [id: string]
  rescan: [item: Summary]
  retry: []
}>()

const pageSize = 12
const query = ref('')
const mode = ref<Mode | ''>('')
const order = ref<'newest' | 'oldest'>('newest')
const page = ref(1)
const list = ref<HTMLElement | null>(null)
const dialog = ref<HTMLDialogElement | null>(null)
const selectedId = ref('')
const detail = ref<Scan | null>(null)
const detailError = ref('')
const pendingTotal = computed(() => props.tasks.reduce((count, item) => count + item.pending_reviews, 0))
const filterCounts = computed(() => Object.fromEntries(
  taskFilters.map(({ id, matches }) => [id, props.tasks.filter(matches).length]),
))
const filtered = computed(() => {
  const matches = taskFilters.find(({ id }) => id === props.filter)?.matches
  const search = query.value.trim().toLowerCase()
  const direction = order.value === 'newest' ? -1 : 1
  return props.tasks.filter((item) =>
    (!matches || matches(item)) && (!mode.value || item.mode === mode.value) &&
    `${taskLabel(item)} ${sourceOf(item)} ${item.sample_id} ${modeLabels[item.mode]} ${configuredSource[item.mode]} ${item.id}`
      .toLowerCase().includes(search),
  ).sort((left, right) => direction * (Date.parse(left.created_at) - Date.parse(right.created_at)))
})
const pageCount = computed(() => Math.max(1, Math.ceil(filtered.value.length / pageSize)))
const start = computed(() => (page.value - 1) * pageSize)
const visible = computed(() => filtered.value.slice(start.value, start.value + pageSize))
watch([() => props.filter, query, mode, order], () => { page.value = 1 })
watch(pageCount, (count) => { page.value = Math.min(page.value, count) })

const selected = computed(() => props.tasks.find((item) => item.id === selectedId.value))
const pendingPatch = computed(() => detail.value?.repairs.find((item) => item.status === 'succeeded' && !item.review))
const closedPatches = computed(() => [
  { label: '已批准', count: detail.value?.repairs.filter((item) => item.review === 'approved').length },
  { label: '已拒绝', count: detail.value?.repairs.filter((item) => item.review === 'rejected').length },
  { label: '修复失败', count: detail.value?.repairs.filter((item) => item.status === 'failed').length },
].filter(({ count }) => count))
const severityCounts = computed(() => {
  const counts = new Map<string, number>()
  for (const finding of detail.value?.findings ?? []) {
    const key = finding.severity ?? 'unrated'
    counts.set(key, (counts.get(key) ?? 0) + 1)
  }
  return (['critical', 'high', 'medium', 'low', 'unrated'] as const)
    .filter((key) => counts.has(key))
    .map((key) => ({ key, label: severityLabel(key === 'unrated' ? null : key), count: counts.get(key) }))
})
const detailRevision = computed(() => {
  const item = selected.value
  return item && [item.id, item.status, item.stage, item.finding_count, item.pending_reviews, item.active_repairs].join(':')
})
watch(detailRevision, async (_, __, onCleanup) => {
  let current = true
  onCleanup(() => { current = false })
  detailError.value = ''
  const id = selected.value?.id
  if (!id) {
    detail.value = null
    if (dialog.value?.open) dialog.value.close()
    return
  }
  try {
    const result = await api<Scan>(`/tasks/${id}`)
    if (current) detail.value = result
  } catch (reason) {
    if (current) detailError.value = (reason as Error).message
  }
})

function sourceOf(item: Summary) {
  return item.upload_name ? '上传代码' : sampleVariant(item.sample_id)
}

function showDetails(id: string) {
  detail.value = null
  selectedId.value = id
  dialog.value?.showModal()
}

function openFullTask(id: string) {
  dialog.value?.close()
  emit('openTask', id)
}

function openPatch(id: string) {
  dialog.value?.close()
  emit('openPatch', id)
}

function closeMenu(event: Event) {
  const menu = (event.currentTarget as HTMLElement).closest('details')
  if (!menu) return
  menu.open = false
  menu.querySelector('summary')?.focus()
}

function closeUnfocusedMenu(event: FocusEvent) {
  const menu = event.currentTarget as HTMLDetailsElement
  if (event.relatedTarget instanceof Node && !menu.contains(event.relatedTarget)) menu.open = false
}

function closeOutsideMenu(event: PointerEvent) {
  const menu = list.value?.querySelector<HTMLDetailsElement>('.task-menu[open]')
  if (menu && event.target instanceof Node && !menu.contains(event.target)) menu.open = false
}

onMounted(() => document.addEventListener('pointerdown', closeOutsideMenu))
onUnmounted(() => document.removeEventListener('pointerdown', closeOutsideMenu))

function clearFilters() {
  query.value = ''
  mode.value = ''
  emit('filter', 'all')
}
</script>

<template>
  <header class="page-heading scans-heading">
    <div>
      <h1 tabindex="-1">扫描任务</h1>
      <p v-if="connection === 'online'">
        {{ tasks.length }} 项任务<span v-if="pendingTotal"> · {{ pendingTotal }} 项补丁待审核</span>
      </p>
    </div>
    <button class="button primary" :disabled="connection !== 'online'" @click="emit('create')">
      <Plus :size="16" aria-hidden="true" /> 新建扫描
    </button>
  </header>

  <section ref="list" class="task-list" aria-label="扫描任务列表">
    <div class="list-toolbar">
      <div class="filters" role="group" aria-label="按状态筛选">
        <button v-for="item in taskFilters" :key="item.id" :aria-pressed="item.id === filter" @click="emit('filter', item.id)">
          {{ item.label }}<span v-if="connection === 'online'" class="mono">{{ filterCounts[item.id] }}</span>
        </button>
      </div>
      <div class="task-tools">
        <label class="task-search">
          <Search :size="15" aria-hidden="true" /><span class="sr-only">搜索任务</span>
          <input v-model="query" type="search" placeholder="搜索任务、文件名或 ID" />
        </label>
        <select v-model="mode" aria-label="检测方式">
          <option value="">全部检测方式</option>
          <option v-for="(label, value) in modeLabels" :key="value" :value="value">{{ label }}</option>
        </select>
        <select v-model="order" aria-label="按创建时间排序">
          <option value="newest">最新优先</option>
          <option value="oldest">最早优先</option>
        </select>
      </div>
    </div>
    <table v-if="visible.length" class="scans-table" role="table">
      <colgroup><col class="task-name-col" /><col /><col /><col /><col /><col class="task-actions-col" /></colgroup>
      <thead role="rowgroup">
        <tr role="row">
          <th scope="col">代码 / 任务</th>
          <th scope="col">扫描状态</th>
          <th scope="col">检测方式</th>
          <th scope="col">风险 / 发现</th>
          <th scope="col">补丁审核</th>
          <th scope="col"><span class="sr-only">操作</span></th>
        </tr>
      </thead>
      <tbody role="rowgroup">
        <tr v-for="item in visible" :key="item.id" :class="{ 'selected-task': item.id === selectedId }" role="row">
          <td class="task-code" role="cell">
            <button class="task-link" :title="taskLabel(item)" aria-haspopup="dialog" @click="showDetails(item.id)">
              <FileCode2 :size="16" aria-hidden="true" />
              <span>
                <strong>{{ item.upload_name ?? sampleLabel(item.sample_id, false) }}</strong>
                <small>{{ sourceOf(item) }} · <time :datetime="item.created_at" :title="new Date(item.created_at).toLocaleString('zh-CN')">{{ timeLabel(item.created_at) }}</time></small>
              </span>
            </button>
          </td>
          <td class="task-scan-status" role="cell">
            <span class="scan-state" :class="item.status">
              <LoaderCircle v-if="item.status === 'running'" class="spin" :size="14" aria-hidden="true" />
              <Clock3 v-else-if="item.status === 'queued'" :size="14" aria-hidden="true" />
              <CircleAlert v-else-if="item.status === 'failed'" :size="14" aria-hidden="true" />
              {{ statusLabel(item.status) }}
            </span>
            <small v-if="item.status === 'running' && item.stage" class="task-status-detail">{{ stageLabel(item.stage) }}</small>
            <small v-else-if="item.status === 'failed' && item.stage" class="task-status-detail" :title="item.error ?? undefined">{{ stageLabel(item.stage) }}</small>
          </td>
          <td class="task-method" role="cell">{{ configuredSource[item.mode] }}</td>
          <td class="task-risk" role="cell">
            <span v-if="item.status !== 'succeeded'" class="muted" aria-label="暂无扫描结果">—</span>
            <span v-else-if="!item.finding_count" class="muted">未发现</span>
            <span v-else class="task-inline" :title="item.severity ? '按 CWE 默认等级取最高风险' : '未评级'">
              <span class="scan-risk-label" :class="item.severity">{{ severityLabel(item.severity) }}</span>
              <span class="task-number">{{ item.finding_count }} 项</span>
            </span>
          </td>
          <td class="task-patches" role="cell">
            <span v-if="item.pending_reviews" class="task-inline pending-patch">
              <GitPullRequest :size="14" aria-hidden="true" />{{ item.pending_reviews }} 待审
            </span>
            <span v-if="item.active_repairs" class="task-inline active-patch">
              <LoaderCircle :size="14" class="spin" aria-hidden="true" />{{ item.active_repairs }} 修复中
            </span>
            <span v-if="!item.pending_reviews && !item.active_repairs" class="muted" aria-label="暂无待审或进行中的补丁">—</span>
          </td>
          <td class="task-actions" role="cell">
            <div class="task-inline">
              <details class="task-menu" name="task-operations" @focusout="closeUnfocusedMenu" @keydown.esc.stop="closeMenu">
                <summary class="icon-button" :aria-label="`${taskLabel(item)}的更多操作`"><MoreHorizontal :size="17" aria-hidden="true" /></summary>
                <div class="task-menu-items">
                  <button @click="closeMenu($event); openFullTask(item.id)">查看完整任务</button>
                  <button v-if="!item.upload_name && samples.some((sample) => sample.id === item.sample_id)"
                    @click="closeMenu($event); emit('rescan', item)">重新扫描</button>
                  <a v-if="!active(item)" :href="`/api/tasks/${item.id}/report`" @click="closeMenu">
                    <ArrowDownToLine :size="14" aria-hidden="true" /> 导出报告
                  </a>
                </div>
              </details>
              <button class="icon-button task-arrow" :aria-label="`查看${taskLabel(item)}的任务摘要`" aria-haspopup="dialog" @click="showDetails(item.id)">
                <ChevronRight :size="16" aria-hidden="true" />
              </button>
            </div>
          </td>
        </tr>
      </tbody>
    </table>
    <div v-else class="empty" role="status">
      <ListChecks :size="19" aria-hidden="true" />
      <strong v-if="connection === 'loading'">正在读取任务</strong>
      <template v-else-if="connection === 'offline'">
        <strong>暂时无法读取任务</strong><button class="text-button" @click="emit('retry')">重试</button>
      </template>
      <template v-else-if="tasks.length">
        <strong>没有匹配的任务</strong><button class="text-button" @click="clearFilters">清除筛选</button>
      </template>
      <strong v-else>暂无扫描任务</strong>
    </div>
    <footer v-if="connection === 'online'" class="tasks-footer">
      <p aria-live="polite">
        <template v-if="visible.length">显示第 {{ start + 1 }}–{{ start + visible.length }} 项，共 {{ filtered.length }} 项</template>
        <template v-else>显示 0 项</template>
        <span v-if="filtered.length !== tasks.length"> · 全部 {{ tasks.length }} 项</span>
      </p>
      <nav v-if="filtered.length" class="task-pagination" aria-label="任务分页">
        <button class="icon-button" aria-label="上一页" :disabled="page <= 1" @click="page--"><ChevronLeft :size="16" aria-hidden="true" /></button>
        <span>第 {{ page }} / {{ pageCount }} 页</span>
        <button class="icon-button" aria-label="下一页" :disabled="page >= pageCount" @click="page++"><ChevronRight :size="16" aria-hidden="true" /></button>
      </nav>
    </footer>
  </section>

  <dialog ref="dialog" class="task-drawer" aria-labelledby="task-summary-heading" @close="selectedId = ''"
    @click.self="dialog?.close()">
    <section class="task-drawer-panel">
      <header class="task-drawer-header">
        <h2 id="task-summary-heading">任务摘要</h2>
        <button class="icon-button" aria-label="关闭任务摘要" autofocus @click="dialog?.close()"><X :size="19" aria-hidden="true" /></button>
      </header>
      <div v-if="selected" class="task-drawer-body">
        <section class="task-drawer-title">
          <h3>{{ selected.upload_name ?? sampleLabel(selected.sample_id, false) }}</h3>
          <p>{{ sourceOf(selected) }} · <span class="scan-state" :class="selected.status">{{ statusLabel(selected.status) }}</span></p>
          <p v-if="selected.status === 'failed'" class="drawer-error">{{ stageLabel(selected.stage) }}<template v-if="selected.error"> · {{ selected.error }}</template></p>
          <p v-else-if="active(selected) && selected.stage">{{ stageLabel(selected.stage) }}</p>
        </section>
        <section>
          <h3>任务信息</h3>
          <dl class="task-drawer-data">
            <dt>检测配置</dt><dd>{{ modeLabels[selected.mode] }} · {{ configuredSource[selected.mode] }}</dd>
            <dt>创建时间</dt><dd><time :datetime="selected.created_at">{{ new Date(selected.created_at).toLocaleString('zh-CN') }}</time></dd>
            <template v-if="detail?.metadata?.elapsed_ms != null">
              <dt>扫描耗时</dt><dd>{{ detail.metadata.elapsed_ms }} ms</dd>
            </template>
            <template v-if="selected.status === 'succeeded' && detail">
              <dt>已扫描文件</dt><dd>{{ detail.scanned_files.length }} 个</dd>
            </template>
            <dt>任务 ID</dt><dd class="mono">{{ selected.id }}</dd>
          </dl>
        </section>
        <section>
          <h3>风险摘要</h3>
          <p v-if="active(selected)" class="muted">等待扫描结果</p>
          <p v-else-if="selected.status === 'failed'" class="muted">扫描失败，暂无检测结果</p>
          <p v-else-if="!selected.finding_count" class="muted">未发现告警</p>
          <template v-else>
            <p>共 {{ selected.finding_count }} 项发现</p>
            <ul v-if="severityCounts.length" class="task-risk-breakdown">
              <li v-for="group in severityCounts" :key="group.key">
                <span class="scan-risk-label" :class="group.key">{{ group.label }}</span>
                <span class="task-number">{{ group.count }} 项</span>
              </li>
            </ul>
            <p v-else class="muted">最高风险 {{ severityLabel(selected.severity) }}</p>
          </template>
        </section>
        <section>
          <h3>补丁状态</h3>
          <p v-if="selected.pending_reviews" class="pending-patch">{{ selected.pending_reviews }} 项待审核</p>
          <p v-if="selected.active_repairs">{{ selected.active_repairs }} 项修复中</p>
          <p v-for="group in closedPatches" :key="group.label">{{ group.count }} 项{{ group.label }}</p>
          <p v-if="!selected.pending_reviews && !selected.active_repairs && !closedPatches.length" class="muted">
            {{ detail ? '暂无补丁记录' : '暂无待审或进行中的补丁' }}
          </p>
        </section>
        <p v-if="detailError" class="drawer-error" role="status">无法读取任务详情。{{ detailError }}</p>
      </div>
      <footer v-if="selected" class="task-drawer-footer">
        <button v-if="selected.pending_reviews && pendingPatch" class="button" @click="openPatch(pendingPatch.id)">
          <GitPullRequest :size="15" aria-hidden="true" />进入补丁审查
        </button>
        <button class="button primary" @click="openFullTask(selected.id)">查看完整任务<ChevronRight :size="15" aria-hidden="true" /></button>
      </footer>
    </section>
  </dialog>
</template>
