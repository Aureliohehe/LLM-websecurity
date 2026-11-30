<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { ChevronRight } from '@lucide/vue'
import { api, type Finding, type FindingContext } from './api'
import { locationOf, severityLabel, sourceLabel, sourcesOf } from './presentation'

const props = defineProps<{ finding: Finding; taskId: string; uploaded: boolean; hasPatch?: boolean }>()
const emit = defineEmits<{ openPatch: [] }>()
const selectedEvidence = computed(() => sourcesOf(props.finding).map((source) => ({
  source,
  entries: props.finding.evidence?.filter((entry) => entry.source === source) ?? [],
})))
const contextUrl = computed(() => props.uploaded ? '' :
  `/tasks/${props.taskId}/findings/${props.finding.id}/context`)
const codeContext = ref<FindingContext | null>(null)
const loadingContext = ref(false)
watch(contextUrl, async (url, _, onCleanup) => {
  codeContext.value = null
  loadingContext.value = !!url
  if (!url) return
  let current = true
  onCleanup(() => { current = false })
  try {
    const context = await api<FindingContext | null>(url)
    if (current) codeContext.value = context
  } catch {
    // The finding location remains available when the snapshot cannot be loaded.
  } finally {
    if (current) loadingContext.value = false
  }
}, { immediate: true })
</script>

<template>
  <div class="evidence">
    <div class="evidence-summary">
      <h2>检测证据</h2>
      <span class="severity" :class="finding.severity">{{
        severityLabel(finding.severity)
      }}</span>
    </div>
    <article v-for="{ source, entries } in selectedEvidence" :key="source" class="evidence-source">
      <h3>{{ sourceLabel(source) }}</h3>
      <template v-if="entries.length">
        <div v-for="entry in entries" :key="`${entry.start_line}-${entry.end_line}`" class="evidence-entry">
          <p class="mono">{{ locationOf({ ...entry, path: finding.path }) }} · {{ entry.rule_id }}</p>
          <p>{{ entry.message ?? '本次模型输出未提供可识别的具体依据。' }}</p>
        </div>
      </template>
      <template v-else-if="source === finding.source">
        <p class="mono">{{ locationOf(finding) }} · {{ finding.rule_id }}</p>
        <p>{{ finding.message }}</p>
      </template>
      <p v-else>当前报告未保存此来源的独立证据。</p>
    </article>
    <div class="evidence-source">
      <h3>代码上下文</h3>
      <ol v-if="codeContext" class="source-context mono" :start="codeContext.start_line">
        <li v-for="(line, index) in codeContext.lines" :key="index"
          :class="{ 'source-hit': codeContext.start_line + index >= finding.start_line &&
            codeContext.start_line + index <= finding.end_line }">
          <code>{{ line || ' ' }}</code>
        </li>
      </ol>
      <p v-else-if="loadingContext" role="status">正在读取代码上下文。</p>
      <p v-else-if="uploaded">上传任务可通过报告中的文件和行号定位。</p>
      <p v-else>扫描时的代码上下文不可用，仍可按报告中的文件和行号定位。</p>
      <button v-if="hasPatch" class="text-button" @click="emit('openPatch')">
        查看补丁 Diff <ChevronRight :size="14" aria-hidden="true" />
      </button>
    </div>
  </div>
</template>
