<script setup lang="ts">
import { ChevronDown } from '@lucide/vue'
import type { RepairDetail } from './api'
import { stageLabel, statusLabel } from './presentation'

defineProps<{ attempts: NonNullable<RepairDetail['report']>['attempts'] }>()
</script>

<template>
  <section
    v-if="attempts.length"
    class="inspection-section"
    aria-labelledby="validation-heading"
  >
    <h3 id="validation-heading">验证结果</h3>
    <details
      v-for="attempt in attempts"
      :key="attempt.number"
      :open="attempts.length === attempt.number"
      class="attempt"
    >
      <summary>
        第 {{ attempt.number }} 次验证
        <span class="status" :class="attempt.status">{{ statusLabel(attempt.status) }}</span
        ><ChevronDown :size="14" aria-hidden="true" />
      </summary>
      <p v-if="attempt.error" class="attempt-error">{{ attempt.error }}</p>
      <ul>
        <li v-for="(check, name) in attempt.checks" :key="name">
          <span>{{ stageLabel(String(name)) }}</span
          ><span v-if="check.elapsed_ms != null" class="mono muted">{{ check.elapsed_ms }} ms</span
          ><span class="status" :class="check.status">{{ statusLabel(check.status) }}</span>
        </li>
      </ul>
    </details>
  </section>
</template>
