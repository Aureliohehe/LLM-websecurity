<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { Download, Play } from '@lucide/vue'
import { api, type EvaluationArchive, type EvaluationCounts, type EvaluationMetrics, type EvaluationRun, type Mode } from './api'
import { modeLabels, sampleLabel, statusLabel, timeLabel } from './presentation'
import './evaluation.css'

const modes = ['sast', 'llm', 'hybrid'] as const
const methodNames: Record<Mode, string> = { sast: 'Semgrep', llm: 'LLM', hybrid: 'Hybrid' }
const repairModes = ['fixed_input', ...modes] as const
const cweSamples: Record<string, string> = {
  'CWE-22': 'path-traversal',
  'CWE-78': 'command-injection',
  'CWE-79': 'cross-site-scripting',
  'CWE-89': 'sql-injection',
  'CWE-502': 'unsafe-deserialization',
  'CWE-798': 'hardcoded-credential',
}

type Source = 'frozen' | 'development'
type MatrixView = 'f1' | 'coverage'
type ComparisonRow = { mode: Mode; metrics: EvaluationMetrics; counts: EvaluationCounts }
type Indicator = {
  label: string
  display: (row: ComparisonRow) => string | number
  score?: (row: ComparisonRow) => number | null
}

const archive = ref<EvaluationArchive | null>(null)
const run = ref<EvaluationRun | null>(null)
const source = ref<Source>('frozen')
const scope = ref<'effective' | 'common'>('effective')
const matrixView = ref<MatrixView>('f1')
const loadingArchive = ref(true)
const loadingRun = ref(true)
const submitting = ref(false)
const runError = ref('')
const launchError = ref('')
const archiveError = ref('')
const report = computed(() => source.value === 'frozen' ? archive.value?.detection : run.value?.report)
const matching = computed(() => scope.value === 'common' ? report.value?.common_success : null)
const planned = computed(() => matching.value?.planned_samples ?? report.value?.metrics.sast.planned)
const rows = computed<ComparisonRow[]>(() => {
  const current = report.value
  if (!current) return []
  return modes.map((mode) => {
    const common = matching.value?.by_mode[mode]
    return { mode, metrics: common ?? current.metrics[mode], counts: common ?? current.summary[mode] }
  })
})
const matrix = computed(() => {
  const byCwe = report.value?.by_cwe
  if (!byCwe) return []
  const cwes = [...new Set(modes.flatMap((mode) => Object.keys(byCwe[mode])))]
  return cwes.sort((a, b) => a.localeCompare(b, undefined, { numeric: true })).map((cwe) => {
    const cells = modes.map((mode) => ({ mode, data: byCwe[mode][cwe] }))
    return { cwe, cells, best: bestScore(cells.map(({ data }) => data?.[matrixView.value])) }
  })
})
const scopeLabel = computed(() => matching.value ? '共同成功样本' : '各方法有效样本')
const active = computed(() => ['queued', 'running'].includes(run.value?.status ?? ''))

const metric = (value: number | null | undefined) => value == null ? '—' : value.toFixed(3)
const seconds = new Intl.NumberFormat('zh-CN', { minimumFractionDigits: 2, maximumFractionDigits: 2 })
const integer = new Intl.NumberFormat('zh-CN')
const percent = new Intl.NumberFormat('zh-CN', { style: 'percent', maximumFractionDigits: 1 })
const elapsed = (value: number | null | undefined) => value == null ? '—' : seconds.format(value / 1000) + ' s'

const qualityIndicator = (label: string, key: 'precision' | 'recall' | 'f1'): Indicator => ({
  label,
  display: ({ metrics }) => metric(metrics[key]),
  score: ({ metrics }) => metrics[key],
})
const metricGroups: { title: string; indicators: Indicator[] }[] = [
  { title: '检测有效性', indicators: [
    qualityIndicator('精确率 Precision', 'precision'),
    qualityIndicator('召回率 Recall', 'recall'),
    qualityIndicator('F1', 'f1'),
    { label: '误报 / 漏报', display: ({ counts }) => counts.FP + ' / ' + counts.FN },
  ] },
  { title: '运行可靠性', indicators: [
    { label: '计分 / 计划', display: ({ metrics }) => metrics.scored + ' / ' + metrics.planned },
    { label: '运行失败', display: ({ counts }) => counts.failed },
  ] },
  { title: '计算开销', indicators: [
    { label: '平均耗时', display: ({ metrics }) => elapsed(metrics.mean_elapsed_ms) },
    { label: '报告 Token', display: ({ metrics }) => {
      const total = metrics.token_usage.total_tokens.total
      return total == null ? '—' : integer.format(total)
    } },
  ] },
]

function bestScore(values: (number | null | undefined)[]) {
  const best = Math.max(0, ...values.map((value) => value ?? 0))
  return best > 0 ? best : null
}

const comparison = computed(() => metricGroups.map((group) => ({
  title: group.title,
  indicators: group.indicators.map((indicator) => ({
    ...indicator,
    best: indicator.score ? bestScore(rows.value.map(indicator.score)) : null,
  })),
})))

const observation = computed(() => {
  const high = bestScore(rows.value.map(({ metrics }) => metrics.f1))
  if (high == null) return ''
  const leaders = rows.value.filter(({ metrics }) => metrics.f1 === high)
  if (leaders.length > 1) {
    return leaders.map(({ mode }) => methodNames[mode]).join('、') + ' 并列最高 F1（' + metric(high) + '）。'
  }
  const [leader] = leaders
  const leaderTime = leader.metrics.mean_elapsed_ms
  const slower = leaderTime != null && rows.value
    .filter(({ mode }) => mode !== leader.mode)
    .every(({ metrics }) => metrics.mean_elapsed_ms != null && metrics.mean_elapsed_ms < leaderTime)
  return methodNames[leader.mode] + ' 取得最高 F1（' + metric(high) + '）' + (slower ? '，平均耗时也最高。' : '。')
})
const unequalCoverage = computed(() => new Set(rows.value.map(({ metrics }) => metrics.scored)).size > 1)

let timer: ReturnType<typeof setTimeout> | undefined
let stopped = false

function selectSource(value: Source) {
  if (source.value === value) return
  source.value = value
  scope.value = 'effective'
}

async function readRun() {
  clearTimeout(timer)
  try {
    const result = await api<EvaluationRun | null>('/evaluation/runs')
    if (!stopped) {
      run.value = result
      runError.value = ''
      if (!result?.report?.common_success && source.value === 'development') scope.value = 'effective'
    }
  } catch (reason) {
    if (!stopped) runError.value = (reason as Error).message
  } finally {
    loadingRun.value = false
    if (!stopped && active.value) timer = setTimeout(readRun, 1500)
  }
}

async function readArchive() {
  try {
    archive.value = await api<EvaluationArchive>('/evaluation/archive')
  } catch (reason) {
    archiveError.value = (reason as Error).message
  } finally {
    loadingArchive.value = false
  }
}

async function start() {
  if (source.value !== 'development' || active.value || submitting.value || loadingRun.value) return
  submitting.value = true
  launchError.value = ''
  try {
    const { id } = await api<{ id: string }>('/evaluation/runs', {})
    if (stopped) return
    run.value = { id, status: 'queued', created_at: '', finished_at: null, report: null, error: null }
    await readRun()
  } catch (reason) {
    if (!stopped) launchError.value = (reason as Error).message
  } finally {
    submitting.value = false
  }
}

onMounted(() => { void readArchive(); void readRun() })
onUnmounted(() => { stopped = true; clearTimeout(timer) })
</script>

<template>
  <div class="evaluation-page">
    <header class="evaluation-title">
      <p class="evaluation-kicker">Research / Benchmark</p>
      <h1 tabindex="-1">实验评估</h1>
      <p>比较静态规则、语言模型与混合检测方法的有效性、可靠性及计算开销。</p>
    </header>

    <div class="evaluation-toolbar">
      <div class="evaluation-tabs" role="group" aria-label="评价数据集">
        <button type="button" :aria-pressed="source === 'frozen'" @click="selectSource('frozen')">冻结评估集</button>
        <button type="button" :aria-pressed="source === 'development'" @click="selectSource('development')">开发集对照</button>
      </div>
      <div v-if="source === 'development'" class="evaluation-run">
        <span v-if="run" class="evaluation-status" role="status">{{ statusLabel(run.status) }}</span>
        <button type="button" class="button primary" :disabled="active || submitting || loadingRun" @click="start">
          <Play :size="15" aria-hidden="true" /> {{ submitting ? '正在提交' : '运行开发集对照' }}
        </button>
      </div>
    </div>
    <p v-if="source === 'development'" class="evaluation-note">
      运行时将使用全部三种方法，并将已登记的开发样本源码发送给配置的模型服务。
    </p>
    <p v-if="source === 'frozen' && archiveError" class="notice failure" role="alert">{{ archiveError }}</p>
    <template v-if="source === 'development'">
      <p v-if="launchError || runError" class="notice failure" role="alert">{{ launchError || runError }}</p>
      <p v-if="run?.error" class="notice failure" role="alert">{{ run.error }}</p>
    </template>

    <template v-if="report">
      <section class="evaluation-section" aria-labelledby="comparison-heading">
        <header class="evaluation-section-heading">
          <div>
            <p class="evaluation-kicker">Experiment 01</p>
            <h2 id="comparison-heading">综合检测性能</h2>
            <p class="evaluation-meta">
              {{ planned }} 个计划样本 · {{ source === 'frozen' ? '冻结结果' : statusLabel(run?.status ?? '') }}
              <template v-if="source === 'development' && run?.finished_at"> · {{ timeLabel(run.finished_at) }}</template>
            </p>
          </div>
          <a class="evaluation-download" :href="'/api/evaluation/report/' + source">
            <Download :size="16" aria-hidden="true" /> 原始检测报告
          </a>
        </header>

        <fieldset class="evaluation-scope" aria-describedby="scope-description">
          <legend>评价口径</legend>
          <div class="evaluation-scope-options">
            <label>
              <input v-model="scope" type="radio" name="evaluation-scope" value="effective" />
              <span>各方法有效样本</span>
            </label>
            <label>
              <input v-model="scope" type="radio" name="evaluation-scope" value="common" :disabled="!report.common_success" />
              <span>共同成功样本 <small v-if="!report.common_success">暂无数据</small></span>
            </label>
            <label>
              <input type="radio" name="evaluation-scope" value="full" disabled />
              <span>完整评价队列 <small>未实现</small></span>
            </label>
          </div>
          <p id="scope-description">
            {{ matching
              ? `仅比较三种方法均成功计分的 ${matching.scored_samples} / ${matching.planned_samples} 个样本。表中计分与失败均按该子集统计。`
              : '各方法分别按成功计分的样本计算检测指标，原计划中的运行失败单独列出。' }}
          </p>
        </fieldset>

        <div class="evaluation-table-scroll" tabindex="0" role="region" aria-label="综合检测性能表">
          <table class="evaluation-table detection-table">
            <caption class="sr-only">综合检测性能 · {{ scopeLabel }}</caption>
            <thead>
              <tr><th scope="col">评价指标</th><th v-for="mode in modes" :key="mode" scope="col">{{ methodNames[mode] }}</th></tr>
            </thead>
            <tbody v-for="group in comparison" :key="group.title">
              <tr class="evaluation-group"><th scope="rowgroup" :colspan="modes.length + 1">{{ group.title }}</th></tr>
              <tr v-for="indicator in group.indicators" :key="indicator.label" :class="{ 'evaluation-f1': indicator.label === 'F1' }">
                <th scope="row">{{ indicator.label }}</th>
                <td v-for="row in rows" :key="row.mode" :class="{ 'evaluation-best': indicator.best != null && indicator.score?.(row) === indicator.best }">
                  {{ indicator.display(row) }}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-if="observation || unequalCoverage" class="evaluation-observation">
          <h3>实验观察</h3>
          <p>
            {{ observation }}<template v-if="unequalCoverage">
              {{ report.common_success ? '各方法的计分样本数量不同，可切换到共同成功样本比较。' : '各方法的计分样本数量不同。' }}
            </template>
          </p>
        </div>
      </section>

      <section v-if="matrix.length" class="evaluation-section" aria-labelledby="cwe-results">
        <header class="evaluation-section-heading">
          <div>
            <p class="evaluation-kicker">Experiment 02</p>
            <h2 id="cwe-results">分 CWE 检测表现</h2>
            <p class="evaluation-meta">{{ planned }} 个计划样本 · 各方法有效样本 · {{ source === 'frozen' ? '冻结结果' : '开发集结果' }}</p>
          </div>
          <div class="evaluation-tabs matrix-switch" role="group" aria-label="分 CWE 表格视图">
            <button type="button" :aria-pressed="matrixView === 'f1'" @click="matrixView = 'f1'">F1</button>
            <button type="button" :aria-pressed="matrixView === 'coverage'" @click="matrixView = 'coverage'">计分覆盖率</button>
          </div>
        </header>

        <div class="evaluation-table-scroll" tabindex="0" role="region" aria-label="分 CWE 检测表现表">
          <table class="evaluation-table detection-table matrix-table">
            <caption class="sr-only">分 CWE 检测表现 · {{ matrixView === 'f1' ? 'F1 与计分样本数' : '计分覆盖率' }}</caption>
            <thead>
              <tr><th scope="col">漏洞类型</th><th v-for="mode in modes" :key="mode" scope="col">{{ methodNames[mode] }}</th></tr>
            </thead>
            <tbody>
              <tr v-for="{ cwe, cells, best } in matrix" :key="cwe">
                <th scope="row">
                  <span class="evaluation-cwe">{{ cwe }}</span>
                  <span v-if="cweSamples[cwe]" class="evaluation-cwe-name">{{ sampleLabel(cweSamples[cwe], false) }}</span>
                </th>
                <td v-for="{ mode, data } in cells" :key="mode">
                  <div class="evaluation-matrix-cell" :style="{ '--matrix-tint': (data?.[matrixView] ?? 0) * 16 + '%' }">
                    <span :class="{ 'evaluation-best': best != null && data?.[matrixView] === best }">
                      {{ matrixView === 'f1' ? metric(data?.f1) : data?.coverage == null ? '—' : percent.format(data.coverage) }}
                    </span>
                    <small v-if="data">{{ data.scored }} / {{ data.planned }}</small>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <p class="evaluation-note">
          分母为该 CWE 的计划样本数。色深随当前指标值增加。
          <template v-if="matching">共同成功样本的报告仅提供综合指标。</template>
        </p>
      </section>
    </template>
    <p v-else-if="!(source === 'frozen' && archiveError)" class="evaluation-empty" role="status">
      {{ source === 'frozen'
        ? loadingArchive ? '正在读取冻结评估报告' : '暂无冻结评估结果'
        : loadingRun ? '正在读取开发集对照' : active ? '实验排队或运行中，完成后将在这里显示结果' : '暂无开发集对照结果' }}
    </p>

    <section v-if="archive" class="evaluation-section" aria-labelledby="repair-results">
      <header class="evaluation-section-heading">
        <div>
          <p class="evaluation-kicker">Experiment 03</p>
          <h2 id="repair-results">补丁验证实验</h2>
          <p class="evaluation-meta">三类阳性开发样本 · 已归档</p>
        </div>
        <a class="evaluation-download" href="/api/evaluation/report/repair">
          <Download :size="16" aria-hidden="true" /> 原始修复报告
        </a>
      </header>
      <p class="evaluation-scroll-hint" id="repair-scroll-hint">横向滑动查看全部列</p>
      <div class="evaluation-table-scroll" tabindex="0" role="region" aria-label="补丁验证实验表" aria-describedby="repair-scroll-hint">
        <table class="evaluation-table repair-table">
          <caption class="sr-only">按输入方式统计检测、补丁生成与验证结果</caption>
          <thead>
            <tr>
              <th scope="col">输入方式</th><th scope="col">漏检</th><th scope="col">检测失败</th><th scope="col">发起修复</th>
              <th scope="col">生成候选</th><th scope="col">通过 / 阳性</th><th scope="col">平均修复耗时</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="mode in repairModes" :key="mode">
              <th scope="row">{{ mode === 'fixed_input' ? '固定输入' : modeLabels[mode] }}</th>
              <td>{{ mode === 'fixed_input' ? '—' : archive.repairs[mode].missed }}</td>
              <td>{{ mode === 'fixed_input' ? '—' : archive.repairs[mode].detection_failed }}</td>
              <td>{{ archive.repairs[mode].started_repair }}</td>
              <td>{{ archive.repairs[mode].generated ?? '—' }}</td>
              <td>{{ archive.repairs[mode].validated }} / {{ archive.repairs[mode].planned }}</td>
              <td>{{ elapsed(archive.repairs[mode].mean_repair_ms) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p class="evaluation-note">固定输入使用人工标注位置。生成候选按至少生成一份补丁的任务计数，通过率以全部计划阳性样本为分母。</p>
    </section>

    <footer v-if="report" class="evaluation-footnote">
      <p><strong>评价说明</strong>　检测指标应结合计分覆盖率解读。运行失败与误报、漏报分别记录。报告 Token 仅汇总实验产物中记录的用量。</p>
    </footer>
  </div>
</template>
