import type { Summary } from './api'
import { active } from './presentation'

export const taskFilters = [
  { id: 'all', label: '全部', matches: () => true },
  { id: 'active', label: '执行中', matches: active },
  { id: 'review', label: '待审核', matches: (item: Summary) => item.pending_reviews > 0 },
  { id: 'succeeded', label: '已完成', matches: (item: Summary) => item.status === 'succeeded' },
  { id: 'failed', label: '失败', matches: (item: Summary) => item.status === 'failed' },
]
