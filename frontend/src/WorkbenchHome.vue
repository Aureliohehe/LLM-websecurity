<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import {
  ArrowDown,
  ArrowRight,
  CodeXml,
  FileCode2,
  GitPullRequest,
  Play,
  ScanLine,
  ShieldCheck,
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
const pendingCount = computed(() => props.tasks.reduce((count, task) => count + task.pending_reviews, 0))
const snippet = computed(() => {
  if (!record.value) return ''
  const { finding, lines } = record.value
  return lines.slice(finding.start_line - 1, finding.end_line).join('\n')
})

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
  { title: '代码输入', detail: '上传 Python 源码或选择实例样本', icon: Upload },
  { title: '漏洞检测', detail: '选择检测方式，核对告警证据', icon: ScanLine },
  { title: '补丁验证', detail: '在隔离容器中复检并运行回归测试', icon: ShieldCheck },
  { title: '人工审核', detail: '对照差异，批准或拒绝补丁', icon: GitPullRequest },
]

function taskStatus(task: Summary) {
  if (task.status === 'succeeded') return `${task.finding_count} 项发现`
  return { queued: '排队中', running: '扫描中', failed: '扫描失败' }[task.status]
}
</script>

<template>
  <div class="workbench-home">
    <section class="workbench-hero workbench-grid" aria-labelledby="workbench-title">
      <div class="workbench-hero-copy">
        <h1 id="workbench-title" tabindex="-1">让代码安全问题<span>有迹可循。</span></h1>
        <p class="workbench-lead">
          用静态规则与大语言模型发现潜在漏洞，核查检测证据，并审查通过隔离验证的候选补丁。
        </p>
        <div class="workbench-hero-actions">
          <button class="button primary" :disabled="!samples.length" @click="emit('configure')">
            选择实例样本 <ArrowRight :size="16" aria-hidden="true" />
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
          <span id="preview-file" class="mono"><FileCode2 :size="15" aria-hidden="true" /> {{ record ? record.finding.path : '实例样本' }}</span>
          <div v-if="record" class="preview-switch" aria-label="实例样本预览">
            <button :aria-pressed="preview === 'source'" @click="preview = 'source'">原始代码</button>
            <button :aria-pressed="preview === 'evidence'" @click="preview = 'evidence'">检测证据</button>
            <button :aria-pressed="preview === 'patch'" @click="preview = 'patch'">候选修复</button>
          </div>
        </div>
        <ol v-if="record && preview === 'source'" class="preview-code mono" aria-label="实例样本原始代码" tabindex="0">
          <li v-for="(line, index) in record.lines" :key="index" :class="{
            'code-finding': index + 1 >= record.finding.start_line && index + 1 <= record.finding.end_line,
          }"><code>{{ line || ' ' }}</code></li>
        </ol>
        <div v-else-if="record && preview === 'evidence'" class="preview-details" role="region" aria-label="检测证据" tabindex="0">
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
            <div class="preview-caption">
              <p :aria-hidden="preview === 'patch'">实例样本 · 归档运行</p>
              <p :aria-hidden="preview !== 'patch'">已通过隔离验证并批准</p>
            </div>
          </div>
        </div>
      </figure>
    </section>

    <section class="workbench-methods" aria-labelledby="methods-heading">
      <h2 id="methods-heading">选择审查方式</h2>
      <div class="method-options workbench-grid">
        <button
          v-for="method in methods"
          :key="method.id"
          class="method-entry"
          :disabled="!samples.length"
          @click="emit('configure', method.id)"
        >
          <span class="method-meta"
            ><component :is="method.icon" :size="16" aria-hidden="true" />{{ method.engine }}</span
          >
          <span class="method-title">{{ method.label }}<ArrowRight :size="16" aria-hidden="true" /></span>
          <span class="method-detail">{{ method.detail }}</span>
        </button>
      </div>
    </section>

    <div class="workbench-return workbench-grid">
      <section class="workbench-quick" aria-labelledby="quick-heading">
        <h2 id="quick-heading">快速体验</h2>
        <div v-if="featured" class="quick-body workbench-panel">
          <div class="quick-heading">
            <div>
              <p class="quick-kicker">Python 实例样本 <span class="mono">{{ featured.cwe_id }}</span></p>
              <h3>硬编码凭据</h3>
            </div>
            <span class="sample-variant">阳性样本</span>
          </div>
          <div v-if="record && snippet" class="quick-code">
            <span class="mono"><FileCode2 :size="14" aria-hidden="true" /> {{ locationOf(record.finding) }}</span>
            <pre class="mono"><code>{{ snippet }}</code></pre>
          </div>
          <div class="quick-action">
            <p>运行 Semgrep 扫描，在报告中查看这条告警的命中位置。</p>
            <button class="button" :disabled="busy" @click="emit('quick', featured.id)">
              <Play :size="14" aria-hidden="true" /> 运行示例
            </button>
          </div>
        </div>
        <p v-else class="workbench-empty workbench-panel">
          {{ connection === 'loading' ? '正在读取实例样本。' : '实例样本暂不可用。' }}
        </p>
      </section>

      <section class="workbench-activity" aria-labelledby="activity-heading">
        <h2 id="activity-heading">继续工作</h2>
        <div class="workbench-panel activity-body">
          <button v-if="pendingCount" class="pending-task" @click="emit('showPatches')">
            <span class="pending-label">
              <strong class="mono pending-count">{{ pendingCount }}</strong>
              <span>待审核补丁</span>
            </span>
            <span class="continue-label">继续审核 <ArrowRight :size="16" aria-hidden="true" /></span>
          </button>
          <div class="recent-heading">
            <h3>最近任务</h3>
            <button class="workbench-link" @click="emit('showTasks', 'all')">
              全部任务 <ArrowRight :size="14" aria-hidden="true" />
            </button>
          </div>
          <ul v-if="recent.length" class="recent-list" aria-label="最近任务">
            <li v-for="task in recent" :key="task.id">
              <button class="recent-task" @click="emit('openTask', task.id)">
                <span class="recent-description">
                  <strong>{{ taskLabel(task) }}</strong>
                  <small>
                    {{ configuredSource[task.mode] }} ·
                    <time class="mono" :datetime="task.created_at">{{ timeLabel(task.created_at) }}</time>
                  </small>
                </span>
                <span class="recent-status">{{ taskStatus(task) }}</span>
              </button>
            </li>
          </ul>
          <p v-else class="workbench-empty">
            {{
              connection === 'online'
                ? '暂无扫描任务。可以先运行一个实例样本。'
                : connection === 'loading'
                  ? '正在读取任务。'
                  : '无法读取任务。'
            }}
          </p>
        </div>
      </section>
    </div>

    <section id="review-flow" class="workbench-flow" aria-labelledby="flow-heading" tabindex="-1">
      <h2 id="flow-heading">安全审查如何工作</h2>
      <ol class="workbench-grid">
        <li v-for="(step, index) in flow" :key="step.title">
          <component :is="step.icon" class="flow-icon" :size="18" aria-hidden="true" />
          <div><strong>{{ step.title }}</strong><p>{{ step.detail }}</p></div>
          <ArrowRight v-if="index < flow.length - 1" class="flow-arrow" :size="15" aria-hidden="true" />
        </li>
      </ol>
    </section>
  </div>
</template>

<style src="./workbench-home.css"></style>
