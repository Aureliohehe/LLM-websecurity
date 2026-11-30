<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import {
  ArrowDown,
  ArrowRight,
  ChevronRight,
  CodeXml,
  FileCode2,
  GitPullRequest,
  Play,
  ScanLine,
  Upload,
} from '@lucide/vue'
import { api, type Finding, type Mode, type Sample, type Summary } from './api'
import PatchDiff from './PatchDiff.vue'
import { configuredSource, locationOf, sourceLabel, taskLabel, timeLabel } from './presentation'

const props = defineProps<{
  tasks: Summary[]
  samples: Sample[]
  connection: 'loading' | 'online' | 'offline'
  busy: boolean
}>()

const emit = defineEmits<{
  configure: [mode?: Mode]
  upload: []
  quick: [sampleId: string]
  showTasks: [filter: string]
  showPatches: []
  openTask: [id: string, panel?: 'evidence' | 'diff']
}>()

const preview = ref<'source' | 'evidence' | 'patch'>('source')
const record = ref<{ finding: Finding; lines: string[]; patch: string } | null>(null)
const loadingPreview = ref(true)
onMounted(async () => {
  try {
    record.value = await api('/workbench-preview')
  } catch {
    // The other workbench actions can be used without archived preview data.
  } finally {
    loadingPreview.value = false
  }
})
const featured = computed(() => props.samples.find(({ id }) => id === 'hardcoded-credential-positive'))
const recent = computed(() => props.tasks.slice(0, 3))
const pending = computed(() => props.tasks.filter((task) => task.pending_reviews > 0))

const methods = [
  {
    id: 'sast',
    label: '静态扫描',
    engine: 'SEMGREP',
    detail: '按规则定位已知的代码安全问题。',
    icon: ScanLine,
  },
  { id: 'llm', label: '模型审查', engine: 'LLM', detail: '结合上下文分析代码中的潜在风险。', icon: CodeXml },
  {
    id: 'hybrid',
    label: '混合检测',
    engine: 'SEMGREP + LLM',
    detail: '合并两种检测的发现，保留告警来源。',
    icon: GitPullRequest,
  },
] as const

const flow = [
  { title: '代码输入', detail: '上传 Python 源码或选择课程样本' },
  { title: '漏洞检测', detail: 'Semgrep、LLM 或混合检测' },
  { title: '补丁验证', detail: '在 Docker 中复检和回归' },
  { title: '人工审核', detail: '对照差异，批准或拒绝' },
]

function taskStatus(task: Summary) {
  if (task.status === 'succeeded') return `${task.finding_count} 项发现`
  return { queued: '排队中', running: '扫描中', failed: '扫描失败' }[task.status]
}
</script>

<template>
  <div class="workbench-home">
    <section class="workbench-hero" aria-labelledby="workbench-title">
      <div class="workbench-hero-copy">
        <p class="workbench-kicker mono">Application Security / Workbench</p>
        <h1 id="workbench-title" tabindex="-1">让代码安全问题<span>有迹可循。</span></h1>
        <p class="workbench-lead">
          用静态规则与大语言模型发现潜在漏洞，核查检测证据，并审查通过隔离验证的候选补丁。
        </p>
        <div class="workbench-hero-actions">
          <button class="button primary" :disabled="!samples.length" @click="emit('configure')">
            选择课程样本 <ArrowRight :size="16" aria-hidden="true" />
          </button>
          <button class="button" :disabled="connection === 'offline' || busy" @click="emit('upload')">
            <Upload :size="16" aria-hidden="true" /> 上传代码
          </button>
          <a href="#review-flow" class="workbench-link"
            ><ArrowDown :size="14" aria-hidden="true" /> 了解检测流程</a
          >
        </div>
      </div>

      <figure class="workbench-preview" aria-labelledby="preview-file">
        <div class="preview-toolbar">
          <span id="preview-file" class="mono"><FileCode2 :size="15" aria-hidden="true" /> {{ record ? record.finding.path : '课程样本' }}</span>
          <div v-if="record" class="preview-switch" aria-label="课程样本预览">
            <button :aria-pressed="preview === 'source'" @click="preview = 'source'">原始代码</button>
            <button :aria-pressed="preview === 'evidence'" @click="preview = 'evidence'">检测证据</button>
            <button :aria-pressed="preview === 'patch'" @click="preview = 'patch'">候选修复</button>
          </div>
        </div>
        <ol v-if="record && preview === 'source'" class="preview-code mono" aria-label="课程样本原始代码">
          <li v-for="(line, index) in record.lines" :key="index" :class="{
            'code-finding': index + 1 >= record.finding.start_line && index + 1 <= record.finding.end_line,
          }"><code>{{ line || ' ' }}</code></li>
        </ol>
        <div v-else-if="record && preview === 'evidence'" class="preview-details">
          <div v-for="entry in record.finding.evidence" :key="entry.source + entry.start_line">
            <strong>{{ sourceLabel(entry.source) }}</strong>
            <span class="mono">{{ locationOf({ ...entry, path: record.finding.path }) }}</span>
            <p v-if="entry.message">{{ entry.message }}</p>
          </div>
        </div>
        <PatchDiff v-else-if="record" :patch="record.patch" />
        <div v-else class="preview-placeholder" role="status">{{ loadingPreview ? '正在读取样本预览' : '样本预览暂不可用' }}</div>
        <div v-if="record" class="preview-evidence">
          <span class="preview-cwe mono">{{ record.finding.cwe_id }}</span>
          <div><strong>硬编码凭据</strong>
            <p>{{ preview === 'patch' ? '已通过隔离验证并批准' : '课程样本 · 归档运行' }}</p>
          </div>
        </div>
      </figure>
    </section>

    <section class="workbench-methods" aria-labelledby="methods-heading">
      <h2 id="methods-heading">选择审查方式</h2>
      <div class="method-options">
        <button
          v-for="method in methods"
          :key="method.id"
          class="method-entry"
          :disabled="!samples.length"
          @click="emit('configure', method.id)"
        >
          <span class="method-meta mono"
            ><component :is="method.icon" :size="16" aria-hidden="true" />{{ method.engine }}</span
          >
          <span class="method-title">{{ method.label }}<ChevronRight :size="17" aria-hidden="true" /></span>
          <span class="method-detail">{{ method.detail }}</span>
        </button>
      </div>
    </section>

    <div class="workbench-return">
      <section class="workbench-quick" aria-labelledby="quick-heading">
        <div class="workbench-section-heading"><h2 id="quick-heading">快速体验</h2></div>
        <div v-if="featured" class="quick-body">
          <span class="mono quick-kicker"
            >Python 课程样本 <span aria-hidden="true">/</span> {{ featured.cwe_id }}</span
          >
          <h3>硬编码凭据<span>阳性样本</span></h3>
          <p>直接运行一次 Semgrep 扫描，查看规则如何定位凭据所在的代码行。</p>
          <button class="button" :disabled="busy" @click="emit('quick', featured.id)">
            <Play :size="14" aria-hidden="true" /> 运行示例
          </button>
        </div>
        <p v-else class="workbench-empty">
          {{ connection === 'loading' ? '正在读取课程样本。' : '课程样本暂不可用。' }}
        </p>
      </section>

      <section class="workbench-activity" aria-labelledby="recent-heading">
        <div class="workbench-section-heading">
          <h2 id="recent-heading">最近的审查任务</h2>
          <button class="workbench-link" @click="emit('showTasks', 'all')">
            查看全部任务 <ArrowRight :size="14" aria-hidden="true" />
          </button>
        </div>
        <div v-if="pending.length" class="workbench-pending">
          <button class="pending-task" @click="emit('showPatches')">
            <span
              ><strong>待审核补丁</strong
              ><small>{{ pending.reduce((sum, task) => sum + task.pending_reviews, 0) }} 项待审</small></span
            >
            <span class="continue-label">继续审核 <ArrowRight :size="14" aria-hidden="true" /></span>
          </button>
        </div>
        <ul v-if="recent.length" class="recent-list">
          <li v-for="task in recent" :key="task.id">
            <button class="recent-task" @click="emit('openTask', task.id)">
              <span
                ><strong>{{ taskLabel(task) }}</strong
                ><small class="mono"
                  >{{ configuredSource[task.mode] }} · {{ timeLabel(task.created_at) }}</small
                ></span
              >
              <span class="recent-status"
                >{{ taskStatus(task) }}<ChevronRight :size="15" aria-hidden="true"
              /></span>
            </button>
          </li>
        </ul>
        <p v-else class="workbench-empty">
          {{
            connection === 'online'
              ? '暂无扫描任务。可以先运行一个课程样本。'
              : connection === 'loading'
                ? '正在读取任务。'
                : '无法读取任务。'
          }}
        </p>
        <p v-if="!pending.length && connection === 'online'" class="workbench-no-pending">暂无待审核补丁</p>
      </section>
    </div>

    <section id="review-flow" class="workbench-flow" aria-labelledby="flow-heading" tabindex="-1">
      <h2 id="flow-heading">安全审查流程</h2>
      <ol>
        <li v-for="step in flow" :key="step.title">
          <strong>{{ step.title }}</strong
          ><span>{{ step.detail }}</span>
        </li>
      </ol>
    </section>
  </div>
</template>

<style src="./workbench-home.css"></style>
