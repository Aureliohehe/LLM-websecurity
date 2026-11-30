<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { Download, Play } from '@lucide/vue'
import { api, type EvaluationArchive, type EvaluationRun, type Mode } from './api'
import { configuredSource, modeLabels, statusLabel, timeLabel } from './presentation'

const modes: Mode[] = ['sast', 'llm', 'hybrid']
const repairModes = ['fixed_input', ...modes] as const
const archive = ref<EvaluationArchive | null>(null)
const run = ref<EvaluationRun | null>(null)
const source = ref<'frozen' | 'development'>('frozen')
const common = ref(false)
const loading = ref(true)
const submitting = ref(false)
const error = ref('')
const archiveError = ref('')
const report = computed(() => source.value === 'frozen' ? archive.value?.detection : run.value?.report)
const matching = computed(() => common.value ? report.value?.common_success : null)
const rows = computed(() => report.value ? modes.map((mode) => ({
  mode,
  metrics: matching.value?.by_mode[mode] ?? report.value!.metrics[mode],
  counts: matching.value?.by_mode[mode] ?? report.value!.summary[mode],
})) : [])
const cwes = computed(() => Object.keys(report.value?.by_cwe.sast ?? {}).sort((a, b) => a.localeCompare(b, undefined, { numeric: true })))
const active = computed(() => ['queued', 'running'].includes(run.value?.status ?? ''))
const metric = (value: number | null | undefined) => value == null ? '—' : value.toFixed(3)
const seconds = new Intl.NumberFormat('zh-CN', { minimumFractionDigits: 2, maximumFractionDigits: 2 })
const elapsed = (value: number | null) => value == null ? '—' : seconds.format(value / 1000) + ' s'
let timer: ReturnType<typeof setTimeout> | undefined
let stopped = false

function selectSource(value: 'frozen' | 'development') {
  source.value = value
  common.value = false
}

async function readRun() {
  clearTimeout(timer)
  try {
    const result = await api<EvaluationRun | null>('/evaluation/runs')
    if (!stopped) run.value = result
  } catch (reason) {
    if (!stopped) error.value = (reason as Error).message
  } finally {
    if (!stopped && active.value) timer = setTimeout(readRun, 1500)
  }
}

async function start() {
  if (active.value || submitting.value) return
  submitting.value = true
  error.value = ''
  try {
    await api('/evaluation/runs', {})
    selectSource('development')
    await readRun()
  } catch (reason) {
    error.value = (reason as Error).message
  } finally {
    submitting.value = false
  }
}

onMounted(async () => {
  try {
    archive.value = await api<EvaluationArchive>('/evaluation/archive')
  } catch (reason) {
    archiveError.value = (reason as Error).message
  } finally {
    loading.value = false
  }
  if (!stopped) await readRun()
})
onUnmounted(() => { stopped = true; clearTimeout(timer) })
</script>

<template>
  <header class="module-heading">
    <h1 tabindex="-1">实验评估</h1>
    <p>检测方法对照</p>
  </header>
  <div v-if="error" class="notice failure" role="alert">{{ error }}</div>
  <section class="evaluation-controls" aria-label="评价数据集">
    <div class="module-tabs" aria-label="查看评估结果">
      <button :aria-pressed="source === 'frozen'" @click="selectSource('frozen')">冻结评估集</button>
      <button :aria-pressed="source === 'development'" @click="selectSource('development')">开发集对照</button>
    </div>
    <div class="evaluation-run">
      <span v-if="run" class="status" :class="run.status" role="status">{{ statusLabel(run.status) }}</span>
      <button class="button primary" :disabled="active || submitting" @click="start"><Play :size="15" aria-hidden="true" /> 运行开发集对照</button>
    </div>
  </section>
  <p class="evaluation-note muted">开发集对照运行全部三种模式，并将已登记的实例样本源码发送给服务环境配置的模型。</p>
  <p v-if="source === 'frozen' && archiveError" class="notice failure" role="alert">{{ archiveError }}</p>
  <p v-if="source === 'development' && run?.error" class="notice failure" role="alert">{{ run.error }}</p>
  <div v-if="report" class="evaluation-report">
    <section class="evaluation-block" aria-labelledby="comparison-heading">
      <div class="report-heading">
        <div><h2 id="comparison-heading">综合评价</h2>
          <p>{{ matching ? matching.scored_samples + ' 个共同成功样本' : report.summary.sast.total + ' 个有标注的计划样本' }}
            <template v-if="source === 'development' && run?.finished_at"> · {{ timeLabel(run.finished_at) }}</template>
          </p>
        </div>
        <div class="module-actions">
          <label v-if="report.common_success" class="inline-filter"><input v-model="common" type="checkbox" /> 共同成功样本</label>
          <a class="button" :href="'/api/evaluation/report/' + source"><Download :size="16" aria-hidden="true" /> 原始报告</a>
        </div>
      </div>
      <div class="results-grid">
        <figure class="f1-chart" aria-label="三种检测方式的 F1 对比">
          <figcaption>F1 <span class="mono muted">0 — 1</span></figcaption>
          <div v-for="{ mode, metrics } in rows" :key="mode" class="f1-row">
            <span>{{ modeLabels[mode] }}</span>
            <div class="f1-track" aria-hidden="true"><span :class="mode" :style="{ width: (metrics.f1 ?? 0) * 100 + '%' }"></span></div>
            <strong class="mono">{{ metric(metrics.f1) }}</strong>
          </div>
        </figure>
        <div class="metrics-scroll">
          <table class="metrics-table">
            <caption class="sr-only">综合检测指标</caption>
            <thead><tr><th scope="col">指标</th><th v-for="mode in modes" :key="mode" scope="col">{{ configuredSource[mode] }}</th></tr></thead>
            <tbody>
              <tr><th scope="row">精确率</th><td v-for="row in rows" :key="row.mode">{{ metric(row.metrics.precision) }}</td></tr>
              <tr><th scope="row">召回率</th><td v-for="row in rows" :key="row.mode">{{ metric(row.metrics.recall) }}</td></tr>
              <tr><th scope="row">F1</th><td v-for="row in rows" :key="row.mode">{{ metric(row.metrics.f1) }}</td></tr>
              <tr><th scope="row">误报 / 漏报</th><td v-for="row in rows" :key="row.mode">{{ row.counts.FP }} / {{ row.counts.FN }}</td></tr>
              <tr><th scope="row">计分 / 计划</th><td v-for="row in rows" :key="row.mode">{{ row.metrics.scored }} / {{ row.metrics.planned }}</td></tr>
              <tr><th scope="row">运行失败</th><td v-for="row in rows" :key="row.mode">{{ row.counts.failed }}</td></tr>
              <tr><th scope="row">平均耗时</th><td v-for="row in rows" :key="row.mode">{{ elapsed(row.metrics.mean_elapsed_ms) }}</td></tr>
              <tr><th scope="row">报告 Token</th><td v-for="row in rows" :key="row.mode">{{ row.metrics.token_usage.total_tokens.total?.toLocaleString() ?? '—' }}</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>
    <section class="evaluation-block" aria-labelledby="cwe-results">
      <div class="report-heading"><div><h2 id="cwe-results">分 CWE 结果</h2><p>完整运行的 F1 与计分覆盖</p></div></div>
      <div class="metrics-scroll"><table class="metrics-table">
        <thead><tr><th scope="col">CWE</th><th v-for="mode in modes" :key="mode" scope="col">{{ configuredSource[mode] }}</th></tr></thead>
        <tbody><tr v-for="cwe in cwes" :key="cwe"><th scope="row">{{ cwe }}</th>
          <td v-for="mode in modes" :key="mode">
            {{ metric(report.by_cwe[mode][cwe]?.f1) }}
            <small v-if="report.by_cwe[mode][cwe]" class="muted">{{ report.by_cwe[mode][cwe].scored }}/{{ report.by_cwe[mode][cwe].planned }}</small>
          </td>
        </tr></tbody>
      </table></div>
    </section>
  </div>
  <div v-else-if="!(source === 'frozen' && archiveError)" class="empty module-panel" role="status">
    {{ loading ? '正在读取实验报告' : active && source === 'development' ? '实验排队或运行中，完成后将在这里显示结果' : '暂无本次对照的可用结果' }}
  </div>
  <section v-if="archive" class="evaluation-block repair-evaluation" aria-labelledby="repair-results">
    <div class="report-heading"><div><h2 id="repair-results">补丁验证实验</h2><p>三类阳性开发样本 · 已归档</p></div></div>
    <div class="metrics-scroll"><table class="metrics-table">
      <thead><tr><th scope="col">输入方式</th><th scope="col">发起修复</th><th scope="col">通过 / 阳性</th><th scope="col">漏检</th><th scope="col">平均修复耗时</th></tr></thead>
      <tbody><tr v-for="mode in repairModes" :key="mode">
        <th scope="row">{{ mode === 'fixed_input' ? '固定输入' : modeLabels[mode] }}</th>
        <td>{{ archive.repairs[mode].started_repair }}</td>
        <td>{{ archive.repairs[mode].validated }} / {{ archive.repairs[mode].planned }}</td>
        <td>{{ mode === 'fixed_input' ? '—' : archive.repairs[mode].missed }}</td>
        <td>{{ elapsed(archive.repairs[mode].mean_repair_ms) }}</td>
      </tr></tbody>
    </table></div>
  </section>
</template>
