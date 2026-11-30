<script setup lang="ts">
import { computed, ref } from 'vue'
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
import type { Mode, Sample, Summary } from './api'
import { configuredSource, taskLabel, timeLabel } from './presentation'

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
  openTask: [id: string, panel?: 'evidence' | 'diff']
}>()

const preview = ref<'source' | 'patch'>('source')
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
            开始安全审查 <ArrowRight :size="16" aria-hidden="true" />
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
          <span id="preview-file" class="mono"><FileCode2 :size="15" aria-hidden="true" /> config.py</span>
          <div class="preview-switch" aria-label="示例代码视图">
            <button :aria-pressed="preview === 'source'" @click="preview = 'source'">源码</button>
            <button :aria-pressed="preview === 'patch'" @click="preview = 'patch'">修复示例</button>
          </div>
        </div>
        <ol class="preview-code mono" aria-label="硬编码凭据静态示例">
          <li>
            <code><span class="code-keyword">import</span> os</code>
          </li>
          <li>
            <code>DB_HOST = <span class="code-string">"localhost"</span></code>
          </li>
          <li v-if="preview === 'source'" class="code-finding">
            <code>PASSWORD = <span>"example"</span></code>
          </li>
          <li v-else class="code-patch">
            <code>PASSWORD = os.getenv(<span class="code-string">"APP_PASSWORD"</span>)</code>
          </li>
        </ol>
        <div class="preview-evidence">
          <span class="preview-cwe mono">CWE-798</span>
          <div>
            <strong>{{ preview === 'source' ? '硬编码凭据' : '改为从环境变量读取' }}</strong>
            <p>
              {{ preview === 'source' ? '第 3 行直接给密码变量赋了字符串。' : '将凭据读取交给部署环境。' }}
            </p>
          </div>
        </div>
        <div class="preview-footer">静态教学示例 · 非扫描结果</div>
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
          <button class="pending-task" @click="emit('openTask', pending[0].id, 'diff')">
            <span
              ><strong>待审核补丁</strong
              ><small
                >{{ taskLabel(pending[0]) }} · {{ pending[0].pending_reviews }} 项待审</small
              ></span
            >
            <span class="continue-label">继续审核 <ArrowRight :size="14" aria-hidden="true" /></span>
          </button>
          <button
            v-if="pending.length > 1"
            class="workbench-link all-pending"
            @click="emit('showTasks', 'review')"
          >
            查看全部待审核任务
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
