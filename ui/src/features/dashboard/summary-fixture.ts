import { http, HttpResponse } from 'msw'
import type { components } from '@/api/schema'
import { buildRepositories } from '@/mocks/data'

/** Answers for the tests of the home page: a small summary and a repository list to match it. */
export type Summary = components['schemas']['DashboardSummary']
export type TaskRun = NonNullable<Summary['failed_tasks']>[number]
type RepositoryView = components['schemas']['RepositoryView']

export const UNAVAILABLE = 'This part could not be loaded. The server log names the cause.'

const MIB = 1024 ** 2

/** The summary of an administrator on a node where every part was read. */
export const HEALTHY: Summary = {
  public_only: false,
  repositories: { total: 2, offline: 0, by_format: { npm: 2 }, by_type: { hosted: 2 } },
  storage: [{ blob_store: 'fast', used_bytes: 1, quota_bytes: null, health: 'ok' }],
  recent_activity: [],
  failed_tasks: [],
  setup_checklist: [{ id: 'create_token', done: false, link: '/me/tokens' }],
  degraded: false,
}

/** The same node for a caller who is not an administrator. */
export const FOR_A_DEVELOPER: Summary = {
  ...HEALTHY,
  storage: null,
  recent_activity: null,
  failed_tasks: null,
  setup_checklist: null,
  degraded: null,
}

export const FAILED_RUN: TaskRun = {
  id: '0192f6c4-5a1e-7000-8000-00000000008d',
  task_id: '0192f6c4-5a1e-7000-8000-000000000097',
  status: 'failed',
  dry_run: false,
  trigger: 'schedule',
  triggered_by: null,
  node: 'rustryx-0',
  queued_at: '2026-10-24T09:00:00Z',
  started_at: null,
  finished_at: '2026-10-24T09:01:00Z',
  duration_ms: null,
  summary: {},
  error_code: 'blob_store_unavailable',
  log_available: false,
  log_expires_at: null,
}

/** A run whose lease expired: the summary lists it next to the failed ones. */
export const ABANDONED_RUN: TaskRun = {
  ...FAILED_RUN,
  id: '0192f6c4-5a1e-7000-8000-00000000008e',
  status: 'abandoned',
  node: null,
  error_code: 'lease_expired',
}

export const answer = (summary: Partial<Summary>) =>
  http.get('/api/v1/dashboard/summary', () => HttpResponse.json({ ...HEALTHY, ...summary }))

/** A repository of the format; `mebibytes` null stands for statistics the caller may not see. */
export function repositoryOf(
  format: RepositoryView['format'],
  mebibytes: number | null,
): RepositoryView {
  const [seed] = buildRepositories()
  if (seed === undefined) throw new Error('the seed holds at least one repository')
  const stats = { component_count: 1, asset_count: 1, as_of: '2026-10-24T09:00:00Z' }
  return {
    ...seed,
    format,
    stats: mebibytes === null ? null : { ...stats, size_bytes: mebibytes * MIB },
  }
}

/** The repository list with statistics, which the format block reads the sizes from. */
export const listOf = (items: readonly RepositoryView[], next: string | null = null) =>
  http.get('/api/v1/repositories', () => HttpResponse.json({ items, next }))
