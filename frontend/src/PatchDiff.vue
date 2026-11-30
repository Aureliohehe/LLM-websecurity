<script setup lang="ts">
import { computed } from 'vue'

const props = defineProps<{ patch: string }>()

const lines = computed(() => {
  const raw = props.patch.match(/[^\n]*\n|[^\n]+$/g) ?? []
  let before = 0
  let after = 0
  let beforeRemaining = 0
  let afterRemaining = 0

  return raw.map((text) => {
    const hunk = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(text)
    if (hunk) {
      before = Number(hunk[1])
      beforeRemaining = Number(hunk[2] ?? 1)
      after = Number(hunk[3])
      afterRemaining = Number(hunk[4] ?? 1)
      return { text, kind: 'metadata' }
    }
    if (beforeRemaining > 0 || afterRemaining > 0) {
      if (text.startsWith('+')) {
        afterRemaining--
        return { text, kind: 'added', after: after++ }
      }
      if (text.startsWith('-')) {
        beforeRemaining--
        return { text, kind: 'removed', before: before++ }
      }
      if (text.startsWith(' ')) {
        beforeRemaining--
        afterRemaining--
        return { text, kind: 'context', before: before++, after: after++ }
      }
    }
    return { text, kind: 'metadata' }
  })
})
</script>

<template>
  <pre
    class="diff"
    aria-label="候选补丁差异"
    tabindex="0"
  ><code v-for="(line, index) in lines" :key="index" :class="line.kind"><span class="line-number" :data-number="line.before" aria-hidden="true"></span><span class="line-number" :data-number="line.after" aria-hidden="true"></span><span>{{ line.text }}</span></code></pre>
</template>
