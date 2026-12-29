import type { StatusKind } from '@/components/status-badge'
import type { RepositoryStorage } from '@/features/repositories/api'
import { formatLabel } from '@/features/repositories/repo-meta'
import { storageTotals } from '@/features/repositories/storage-overview'
import { t } from '@/i18n'
import type { DashboardSummary } from './api'

/** The calculations of the home page: shares, orders and the notes under the numbers. */

export type StoreUsage = NonNullable<DashboardSummary['storage']>[number]
export type SetupStep = NonNullable<DashboardSummary['setup_checklist']>[number]
type StoreHealth = StoreUsage['health']

export interface FormatRow {
  format: string
  /** Repositories of the format. */
  count: number
  /** Bytes they hold; null when no size of the format is known. */
  sizeBytes: number | null
  /** Share of the bytes, or of the repositories while there are no sizes, 0 to 1. */
  share: number
}

export interface FormatOverview {
  /** What the shares are shares of. */
  basis: 'size' | 'count'
  /** Biggest first. */
  rows: readonly FormatRow[]
  count: number
  totalBytes: number
  /** Repositories whose size the caller may not see: they are missing in the sum. */
  withoutSize: number
  /** False when the sizes cover only the first page of the repositories. */
  complete: boolean
}

const sum = (values: readonly number[]): number => values.reduce((total, value) => total + value, 0)

function byShare(a: FormatRow, b: FormatRow): number {
  return (
    b.share - a.share ||
    b.count - a.count ||
    formatLabel(a.format).localeCompare(formatLabel(b.format))
  )
}

/**
 * The formats of the summary with the sizes of the repository list, when there are any. The
 * summary decides which formats there are: the two answers are read at different moments, and
 * the total has to be the total of the rows. Without a single byte to share out (the sizes are
 * loading, failed, hidden from the caller or all zero) the repositories are shared out instead.
 */
export function formatOverview(
  byFormat: Readonly<Record<string, number>>,
  storage: RepositoryStorage | undefined,
): FormatOverview {
  const items = storage?.items ?? []
  const formats = Object.entries(byFormat).map(([format, count]) => ({
    format,
    count,
    totals: storageTotals(items.filter((repo) => repo.format === format)),
  }))
  const count = sum(formats.map((entry) => entry.count))
  const totalBytes = sum(formats.map((entry) => entry.totals.totalBytes))
  const sized = totalBytes > 0
  const rows = formats.map((entry): FormatRow => {
    const known = sized && entry.totals.count > entry.totals.withoutSize
    return {
      format: entry.format,
      count: entry.count,
      sizeBytes: known ? entry.totals.totalBytes : null,
      share: sized ? entry.totals.totalBytes / totalBytes : count > 0 ? entry.count / count : 0,
    }
  })
  return {
    basis: sized ? 'size' : 'count',
    rows: [...rows].sort(byShare),
    count,
    totalBytes,
    withoutSize: sum(formats.map((entry) => entry.totals.withoutSize)),
    complete: storage?.complete ?? true,
  }
}

/** The smallest share one decimal can show. Less than that is said to be less, not nothing. */
const SMALLEST_SHARE = 0.001

/**
 * "16.1%": one decimal in every row, so the column lines up. The whole is a plain "100%". A
 * share that would round to nothing or to the whole is said to be less or more than the last
 * value one decimal can show: next to a row of "<0.1%" another row cannot read "100.0%".
 */
export function formatShare(share: number, locale?: string): string {
  if (share === 1) return new Intl.NumberFormat(locale, { style: 'percent' }).format(1)
  const percent = new Intl.NumberFormat(locale, {
    style: 'percent',
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
  })
  if (share > 0 && share < SMALLEST_SHARE) return `<${percent.format(SMALLEST_SHARE)}`
  if (share < 1 && share > 1 - SMALLEST_SHARE) return `>${percent.format(1 - SMALLEST_SHARE)}`
  return percent.format(share)
}

const TYPES = ['hosted', 'proxy', 'group'] as const

export interface TypeCount {
  /** The value of the type filter of the repository list. */
  type: string
  /** "114 hosted". */
  text: string
}

/**
 * The types that have repositories, in a fixed order: "114 hosted", "7 proxy", "7 group". A
 * type added later is shown as the server sends it.
 */
export function typeCounts(byType: Readonly<Record<string, number>>): TypeCount[] {
  const known = TYPES.map((type) => ({
    type,
    count: byType[type] ?? 0,
    text: (count: string) => t(`dashboard.state.${type}`, { count }),
  }))
  const added = Object.entries(byType)
    .filter(([type]) => !(TYPES as readonly string[]).includes(type))
    .map(([type, count]) => ({ type, count, text: (shown: string) => `${shown} ${type}` }))
  return [...known, ...added]
    .filter((entry) => entry.count > 0)
    .map((entry) => ({ type: entry.type, text: entry.text(entry.count.toLocaleString()) }))
}

export const HEALTH_STATUS: Record<StoreHealth, StatusKind> = {
  ok: 'ok',
  degraded: 'warning',
  unreachable: 'error',
  unknown: 'unknown',
}

/** Worst first: the first one present gives the note its mark. */
const NOT_HEALTHY = ['unreachable', 'degraded', 'unknown'] as const

/** The stores that are not healthy, counted by state in words. Null when all of them are. */
export function storesNote(
  stores: readonly Pick<StoreUsage, 'health'>[],
): { status: StatusKind; label: string } | null {
  const present = NOT_HEALTHY.map((health) => ({
    health,
    count: stores.filter((store) => store.health === health).length,
  })).filter((entry) => entry.count > 0)
  const worst = present[0]
  if (worst === undefined) return null
  return {
    status: HEALTH_STATUS[worst.health],
    label: present
      .map((entry) => t(`dashboard.state.${entry.health}`, { count: entry.count }))
      .join(', '),
  }
}

/** The space all the stores hold together. */
export function storesUsedBytes(stores: readonly Pick<StoreUsage, 'used_bytes'>[]): number {
  return sum(stores.map((store) => store.used_bytes))
}

/** Used share of the quota in whole percent; null for a store without a quota. */
export function quotaPercent(store: Pick<StoreUsage, 'used_bytes' | 'quota_bytes'>): number | null {
  if (store.quota_bytes === null || store.quota_bytes <= 0) return null
  return Math.round((store.used_bytes / store.quota_bytes) * 100)
}

export interface SetupProgress {
  /** The open steps, then the finished ones, each in the order of the server. */
  steps: readonly SetupStep[]
  done: number
}

export function setupProgress(steps: readonly SetupStep[]): SetupProgress {
  const done = steps.filter((step) => step.done)
  return { steps: [...steps.filter((step) => !step.done), ...done], done: done.length }
}
