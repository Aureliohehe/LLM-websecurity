<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { ArrowDownToLine, ArrowUpRight, Check, GitPullRequest, X } from '@lucide/vue'
import { api, type CatalogRepair, type Decision, type RepairDetail } from './api'
import PatchDiff from './PatchDiff.vue'
import ValidationChecks from './ValidationChecks.vue'
import { active, findingStateLabel, locationOf, repairState, stageLabel, taskLabel, timeLabel } from './presentation'

const props = defineProps<{ initialId: string }>()
const emit = defineEmits<{ openTask: [taskId: string, findingId: number] }>()
const repairs = ref<CatalogRepair[]>([])
const selectedId = ref(props.initialId)
const filter = ref('')
const detail = ref<RepairDetail | null>(null)
const error = ref('')
const loading = ref(true)
const saving = ref(false)
const filtered = computed(() => repairs.value.filter((item) => !filter.value || repairState(item) === filter.value))
const selected = computed(() => filtered.value.find((item) => item.id === selectedId.value)
  ?? filtered.value.find((item) => repairState(item) === 'pending') ?? filtered.value[0])
const pending = computed(() => repairs.value.filter((item) => repairState(item) === 'pending').length)
let timer: ReturnType<typeof setTimeout> | undefined
let stopped = false
let version = 0
let listVersion = 0

watch(() => props.initialId, (id) => { selectedId.value = id; filter.value = '' })
watch(() => selected.value?.id, () => {
  detail.value = null
  void loadDetail()
})

async function loadDetail() {
  const id = selected.value?.id
  const request = ++version
  if (!id) return
  try {
    const result = await api<RepairDetail>('/repairs/' + id)
    if (!stopped && request === version) detail.value = result
  } catch (reason) {
    if (!stopped && request === version) error.value = (reason as Error).message
  }
}

async function load() {
  clearTimeout(timer)
  const request = ++listVersion
  try {
    const previous = selected.value?.id
    const result = await api<CatalogRepair[]>('/repairs')
    if (stopped || request !== listVersion) return
    repairs.value = result
    if (selected.value?.id === previous) await loadDetail()
  } catch (reason) {
    if (!stopped && request === listVersion) error.value = (reason as Error).message
  } finally {
    if (!stopped && request === listVersion) {
      loading.value = false
      if (repairs.value.some(active)) timer = setTimeout(load, 1200)
    }
  }
}

async function review(decision: Decision) {
  if (saving.value || !detail.value) return
  saving.value = true
  error.value = ''
  try {
    selectedId.value = detail.value.id
    await api('/repairs/' + selectedId.value + '/review', { decision }, 'PUT')
    await load()
  } catch (reason) {
    error.value = (reason as Error).message
  } finally {
    saving.value = false
  }
}

onMounted(load)
onUnmounted(() => { stopped = true; clearTimeout(timer) })
</script>

<template>
  <header class="module-heading"><h1 tabindex="-1">补丁审查</h1>
    <p v-if="!loading">{{ repairs.length }} 条修复记录 · {{ pending }} 项待审核</p>
  </header>
  <p v-if="error" class="notice failure" role="alert">{{ error }} <button class="text-button" @click="error = ''; load()">重试</button></p>
  <section class="module-panel" aria-label="候选补丁">
    <div class="patch-toolbar"><GitPullRequest :size="17" aria-hidden="true" /><strong>修复记录</strong>
      <label class="inline-filter">状态 <select v-model="filter" aria-label="补丁状态"><option value="">全部</option>
        <option v-for="state in ['pending', 'approved', 'rejected', 'running', 'queued', 'failed']" :key="state" :value="state">{{ findingStateLabel(state) }}</option>
      </select></label>
    </div>
    <div v-if="selected" class="catalog-grid patch-workspace">
      <div class="catalog-rail">
        <ul class="catalog-list" aria-label="候选补丁列表">
          <li v-for="item in filtered" :key="item.id">
            <button class="catalog-item" :aria-pressed="item.id === selected.id" @click="selectedId = item.id">
              <span class="catalog-item-top"><strong>{{ taskLabel(item) }}</strong><span>{{ findingStateLabel(repairState(item)) }}</span></span>
              <span v-if="item.finding" class="catalog-item-path mono">{{ item.finding.cwe_id }} · {{ locationOf(item.finding) }}</span>
              <time class="mono muted" :datetime="item.created_at">{{ timeLabel(item.created_at) }}</time>
            </button>
          </li>
        </ul>
      </div>
      <div class="catalog-detail patch-detail">
        <div class="catalog-detail-head">
          <div><strong>{{ taskLabel(selected) }}</strong>
            <p v-if="selected.finding">{{ selected.finding.message }}</p>
          </div>
          <button class="button" @click="emit('openTask', selected.task_id, selected.finding_id)">扫描证据 <ArrowUpRight :size="15" aria-hidden="true" /></button>
        </div>
        <div v-if="!detail" class="empty" role="status">正在读取补丁</div>
        <div v-else class="patch-columns">
          <section class="patch-editor" aria-label="候选补丁差异">
            <h2 class="pane-heading">候选差异 <span v-if="selected.finding" class="mono">{{ selected.finding.path }}</span></h2>
            <PatchDiff v-if="detail.patch" :patch="detail.patch" />
            <div v-else class="empty" role="status">{{ active(detail) ? '正在生成或验证补丁' : '未生成候选差异' }}</div>
          </section>
          <aside class="patch-inspector" aria-label="隔离验证和审核">
            <div class="inspection-section">
              <h3>补丁状态</h3>
              <p class="muted">{{ findingStateLabel(repairState(detail)) }}</p>
              <p v-if="detail.report?.model" class="mono muted">{{ detail.report.model }}</p>
              <p v-if="detail.error" class="muted">{{ stageLabel(detail.stage) }} · {{ detail.error }}</p>
            </div>
            <ValidationChecks :attempts="detail.report?.attempts ?? []" />
            <div v-if="!active(detail)" class="inspection-section review-actions">
              <template v-if="detail.status === 'succeeded' && !detail.review">
                <button class="button primary" :disabled="saving" @click="review('approved')"><Check :size="15" aria-hidden="true" /> 批准</button>
                <button class="button" :disabled="saving" @click="review('rejected')"><X :size="15" aria-hidden="true" /> 拒绝</button>
              </template>
              <a v-if="detail.review === 'approved'" class="button primary" :href="'/api/repairs/' + detail.id + '/patch'"><ArrowDownToLine :size="15" aria-hidden="true" /> 下载补丁</a>
              <a class="button" :href="'/api/repairs/' + detail.id + '/report'">验证报告</a>
            </div>
          </aside>
        </div>
      </div>
    </div>
    <div v-else class="empty" role="status">{{ loading ? '正在读取补丁' : repairs.length ? '没有匹配的补丁' : '尚无候选补丁，可从扫描详情发起修复' }}</div>
  </section>
</template>
