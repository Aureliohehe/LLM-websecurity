<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { ArrowUpRight, FileCode2, ListFilter, Search } from '@lucide/vue'
import { api, type CatalogFinding } from './api'
import FindingEvidence from './FindingEvidence.vue'
import { findingState, findingStateLabel, locationOf, severityLabel, sourceLabel, sourcesOf, taskLabel } from './presentation'

const props = defineProps<{ revision: string }>()
const emit = defineEmits<{ openTask: [taskId: string, findingId: number]; openPatch: [repairId: string] }>()
const findings = ref<CatalogFinding[]>([])
const selection = ref('')
const query = ref('')
const cwe = ref('')
const severity = ref('')
const source = ref('')
const state = ref('')
const loading = ref(true)
const error = ref('')
let version = 0
const keyOf = (item: CatalogFinding) => item.task_id + '/' + item.id
const cwes = computed(() => [...new Set(findings.value.map((item) => item.cwe_id))].sort())
const states = ['open', 'queued', 'running', 'pending', 'approved', 'rejected', 'failed', 'scan_only']
const filtered = computed(() => {
  const term = query.value.trim().toLowerCase()
  return findings.value.filter((item) =>
    (!cwe.value || item.cwe_id === cwe.value)
    && (!severity.value || (item.severity ?? 'unrated') === severity.value)
    && (!source.value || sourcesOf(item).includes(source.value))
    && (!state.value || findingState(item) === state.value)
    && (!term || [item.path, locationOf(item), taskLabel(item), item.cwe_id].some((field) => field.toLowerCase().includes(term))),
  )
})
const selected = computed(() => filtered.value.find((item) => keyOf(item) === selection.value) ?? filtered.value[0])

watch(filtered, (items) => {
  if (!items.some((item) => keyOf(item) === selection.value)) selection.value = items[0] ? keyOf(items[0]) : ''
})

async function load() {
  const request = ++version
  loading.value = true
  error.value = ''
  try {
    const result = await api<CatalogFinding[]>('/findings')
    if (request === version) findings.value = result
  } catch (reason) {
    if (request === version) error.value = (reason as Error).message
  } finally {
    if (request === version) loading.value = false
  }
}
onMounted(load)
watch(() => props.revision, load)
</script>

<template>
  <header class="module-heading">
    <h1 tabindex="-1">漏洞中心</h1>
    <p v-if="!loading && !error">{{ findings.length }} 项告警</p>
  </header>
  <p v-if="error" class="notice failure" role="alert">{{ error }} <button class="text-button" @click="load">重试</button></p>
  <section v-else class="module-panel" aria-label="漏洞库">
    <div class="catalog-filters">
      <label class="catalog-search"><Search :size="16" aria-hidden="true" />
        <span class="sr-only">搜索文件、行号或任务</span>
        <input v-model="query" type="search" placeholder="搜索文件、行号或任务" />
      </label>
      <label><span>CWE</span><select v-model="cwe" aria-label="CWE"><option value="">全部</option>
        <option v-for="item in cwes" :key="item">{{ item }}</option>
      </select></label>
      <label><span>风险等级</span><select v-model="severity" aria-label="风险等级"><option value="">全部</option>
        <option v-for="item in ['critical', 'high', 'medium', 'low'] as const" :key="item" :value="item">{{ severityLabel(item) }}</option>
        <option value="unrated">未评级</option>
      </select></label>
      <label><span>来源</span><select v-model="source" aria-label="来源"><option value="">全部</option>
        <option value="semgrep">Semgrep</option><option value="llm">LLM</option>
      </select></label>
      <label><span>处理状态</span><select v-model="state" aria-label="处理状态"><option value="">全部</option>
        <option v-for="item in states" :key="item" :value="item">{{ findingStateLabel(item) }}</option>
      </select></label>
    </div>
    <div v-if="selected" class="catalog-grid">
      <div class="catalog-rail">
        <div class="catalog-count mono"><ListFilter :size="14" aria-hidden="true" /> {{ filtered.length }} 项匹配</div>
        <ul class="catalog-list" aria-label="告警列表">
          <li v-for="item in filtered" :key="keyOf(item)">
            <button class="catalog-item" :aria-pressed="keyOf(item) === selection" @click="selection = keyOf(item)">
              <span class="catalog-item-top"><strong class="mono">{{ item.cwe_id }}</strong>
                <span class="severity" :class="item.severity">{{ severityLabel(item.severity) }}</span>
              </span>
              <span class="catalog-item-path mono">{{ locationOf(item) }}</span>
              <span class="catalog-item-meta"><span>{{ taskLabel(item) }} · {{ sourcesOf(item).map(sourceLabel).join(' + ') }}</span><span>{{ findingStateLabel(findingState(item)) }}</span></span>
            </button>
          </li>
        </ul>
      </div>
      <div class="catalog-detail">
        <div class="catalog-detail-head">
          <div><strong><FileCode2 :size="16" aria-hidden="true" /> {{ taskLabel(selected) }}</strong>
            <p class="mono muted">{{ locationOf(selected) }}</p>
          </div>
          <div class="module-actions">
            <button class="button" @click="emit('openTask', selected.task_id, selected.id)">扫描详情 <ArrowUpRight :size="15" aria-hidden="true" /></button>
            <button v-if="selected.latest_repair" class="button" @click="emit('openPatch', selected.latest_repair.id)">补丁审查</button>
          </div>
        </div>
        <FindingEvidence :finding="selected" :task-id="selected.task_id" :uploaded="!!selected.upload_name" />
      </div>
    </div>
    <div v-else class="empty" role="status">{{ loading ? '正在读取告警' : findings.length ? '没有符合筛选条件的告警' : '暂无扫描告警' }}</div>
  </section>
</template>
