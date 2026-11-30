<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api, type Mode, type Theme, type WorkbenchSettings } from './api'
import { modeLabels } from './presentation'

defineProps<{ theme: Theme }>()
const emit = defineEmits<{ theme: [value: Theme]; saved: [settings: WorkbenchSettings] }>()
const settings = ref<WorkbenchSettings | null>(null)
const mode = ref<Mode>('hybrid')
const cwes = ref<string[]>([])
const baseUrl = ref('')
const model = ref('')
const key = ref('')
const maxTokens = ref<number | ''>('')
const loading = ref(true)
const busy = ref(false)
const error = ref('')
const message = ref('')

function fill(value: WorkbenchSettings) {
  settings.value = value
  mode.value = value.default_mode
  cwes.value = [...value.report_cwes]
  baseUrl.value = value.model.base_url
  model.value = value.model.name
  key.value = ''
  maxTokens.value = value.model.max_tokens ?? ''
  emit('saved', value)
}

async function load() {
  try {
    fill(await api<WorkbenchSettings>('/settings'))
  } catch (reason) {
    error.value = (reason as Error).message
  } finally {
    loading.value = false
  }
}

async function save(reset = false) {
  if (!settings.value || busy.value) return
  busy.value = true
  error.value = ''
  message.value = ''
  try {
    const current = settings.value.model
    const limit = maxTokens.value === '' ? null : maxTokens.value
    const changed = baseUrl.value !== current.base_url || model.value !== current.name || !!key.value || limit !== current.max_tokens
    const modelOverride = changed && !reset
      ? { base_url: baseUrl.value, model: model.value, api_key: key.value || null, max_tokens: limit }
      : undefined
    fill(await api<WorkbenchSettings>('/settings', {
      default_mode: mode.value, report_cwes: cwes.value, model_override: modelOverride, reset_model: reset,
    }, 'PUT'))
    message.value = reset ? '已恢复服务环境的模型配置。' : '设置已保存。'
  } catch (reason) {
    error.value = (reason as Error).message
  } finally {
    busy.value = false
  }
}
onMounted(load)
</script>

<template>
  <header class="module-heading"><h1 tabindex="-1">系统设置</h1></header>
  <p v-if="error" class="notice failure" role="alert">{{ error }} <button v-if="!settings" class="text-button" @click="error = ''; load()">重试</button></p>
  <p v-if="message" class="notice settings-success" role="status">{{ message }}</p>
  <div v-if="loading" class="empty module-panel" role="status">正在读取设置</div>
  <form v-if="settings" class="settings-form" @submit.prevent="save()">
    <section class="settings-row" aria-labelledby="model-settings">
      <div><h2 id="model-settings">模型服务</h2>
        <p>{{ settings.model.source === 'session' ? '当前服务会话配置' : '服务环境配置' }} · {{ settings.model.key_configured ? '已配置密钥' : '待配置密钥' }}</p>
      </div>
      <div class="settings-fields">
        <p v-if="settings.model.error" class="muted">{{ settings.model.error }}</p>
        <label>API 基础地址<input v-model.trim="baseUrl" type="url" maxlength="1024" :disabled="busy" /></label>
        <label>模型标识<input v-model.trim="model" maxlength="200" :disabled="busy" /></label>
        <label>API 密钥<input v-model="key" type="password" autocomplete="new-password" maxlength="4096" :disabled="busy" placeholder="同一服务地址可留空" /></label>
        <label>模型输出上限（Token）<input v-model.number="maxTokens" type="number" min="256" max="8192" step="1" :disabled="busy" placeholder="服务默认值" /></label>
        <p>工作台覆盖配置仅保留到服务重启。密钥不会随设置接口返回。更换地址时须填写该服务的密钥。</p>
        <button v-if="settings.model.source === 'session'" type="button" class="button" :disabled="busy" @click="save(true)">恢复环境配置</button>
      </div>
    </section>
    <section class="settings-row" aria-labelledby="rule-settings">
      <div><h2 id="rule-settings">扫描与规则</h2><p>适用于随后开始的工作台任务。</p></div>
      <div class="settings-fields">
        <label>课程样本默认模式<select v-model="mode" aria-label="课程样本默认模式" :disabled="busy">
          <option v-for="(label, value) in modeLabels" :key="value" :value="value">{{ label }}</option>
        </select></label>
        <fieldset class="settings-rules" :disabled="busy">
          <legend>报告中的 CWE 范围</legend>
          <label v-for="rule in settings.rules" :key="rule.id">
            <input v-model="cwes" type="checkbox" :value="rule.cwe_id" />
            <span><strong class="mono">{{ rule.cwe_id }}</strong> <small>{{ rule.message }}</small></span>
          </label>
        </fieldset>
        <p>引擎仍运行内置规则，工作台报告仅保留所选 CWE。隔离验证和实验评估沿用固定配置。</p>
        <p class="mono">Semgrep 超时 {{ settings.scan_timeout }} s · 模型请求超时 {{ settings.model_timeout }} s</p>
      </div>
    </section>
    <section class="settings-row" aria-labelledby="theme-settings">
      <div><h2 id="theme-settings">外观</h2><p>保存到当前浏览器。</p></div>
      <div class="module-tabs" aria-label="选择主题">
        <button type="button" :aria-pressed="theme === 'light'" @click="emit('theme', 'light')">浅色</button>
        <button type="button" :aria-pressed="theme === 'dark'" @click="emit('theme', 'dark')">深色</button>
      </div>
    </section>
    <footer class="settings-footer"><button class="button primary" type="submit" :disabled="busy || !cwes.length">{{ busy ? '正在保存' : '保存设置' }}</button></footer>
  </form>
</template>
