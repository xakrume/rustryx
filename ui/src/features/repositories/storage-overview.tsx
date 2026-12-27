import type { UseQueryResult } from '@tanstack/react-query'
import { useMemo } from 'react'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { t } from '@/i18n'
import { formatBytes } from '@/lib/format'
import type { RepositoryStorage, RepositoryView } from './api'
import { StorageMap, toStorageMapItems } from './storage-map'

export interface StorageTotals {
  /** Repositories counted, the empty ones included. */
  count: number
  /** Sum of the sizes the server reported. A repository without statistics adds nothing. */
  totalBytes: number
  /** Repositories without statistics: a content selector hides a part from the caller. */
  withoutSize: number
  /** Repositories that are switched offline: what the status filter of the list selects. */
  offline: number
}

export function storageTotals(repositories: readonly RepositoryView[]): StorageTotals {
  return {
    count: repositories.length,
    totalBytes: repositories.reduce((sum, repo) => sum + (repo.stats?.size_bytes ?? 0), 0),
    withoutSize: repositories.filter((repo) => repo.stats === null).length,
    offline: repositories.filter((repo) => !repo.online).length,
  }
}

/**
 * How much is stored in how many repositories. Repositories without a size are not in the sum,
 * and the sentence says so; when none has a size there is no sum to give.
 */
function totalSentence(totals: StorageTotals, complete: boolean): string {
  const { count, withoutSize } = totals
  if (count > 0 && withoutSize === count) {
    return complete
      ? t('repos.summary.noSizes', { count })
      : t('repos.summary.noSizesPartial', { count: count.toLocaleString() })
  }
  const size = formatBytes(totals.totalBytes)
  const total = complete
    ? t('repos.summary.total', { size, count })
    : t('repos.summary.totalPartial', { size, count: count.toLocaleString() })
  return withoutSize > 0
    ? `${total} ${t('repos.summary.withoutSize', { count: withoutSize })}`
    : total
}

export interface StorageSummaryProps {
  storage: RepositoryStorage
  /** True while the list shows offline repositories only. */
  offlineOnly: boolean
  onToggleOffline: () => void
}

/**
 * The sentence under the page title: how much is stored in how many repositories, and how many
 * are offline. Every number is counted from the repositories that were loaded; when the server
 * has more than one page of them the sentence says "the first N". The offline count is a
 * button that turns the status filter of the list on and off.
 */
export function StorageSummary({ storage, offlineOnly, onToggleOffline }: StorageSummaryProps) {
  const totals = useMemo(() => storageTotals(storage.items), [storage.items])
  return (
    <>
      {totalSentence(totals, storage.complete)}
      {totals.offline > 0 ? (
        <>
          {' '}
          <button
            type="button"
            aria-pressed={offlineOnly}
            onClick={onToggleOffline}
            className="rounded-sm font-semibold text-signal-text underline underline-offset-[3px] hover:no-underline"
          >
            {t('repos.summary.offline', { count: totals.offline })}
          </button>
        </>
      ) : null}
    </>
  )
}

/** A line of this height keeps the header from jumping while the summary loads. */
const NO_SUMMARY_YET = '\u00a0'

export interface StorageHeadlineProps extends Omit<StorageSummaryProps, 'storage'> {
  query: UseQueryResult<RepositoryStorage>
}

/**
 * What stands under the page title: the summary once the sizes are known, an empty line while
 * they load, and the plain description of the page when there is nothing to count (no
 * repository yet, or the sizes could not be loaded).
 */
export function StorageHeadline({ query, offlineOnly, onToggleOffline }: StorageHeadlineProps) {
  const storage = query.data
  if (storage === undefined) return query.isError ? t('repos.list.description') : NO_SUMMARY_YET
  if (storage.items.length === 0) return t('repos.list.description')
  return (
    <StorageSummary storage={storage} offlineOnly={offlineOnly} onToggleOffline={onToggleOffline} />
  )
}

/**
 * The storage map with its loading and failure states. While the sizes load, a placeholder of
 * the map's height keeps the list from jumping. A failure is said in a line with a retry: the
 * list under it works without the map.
 */
export function StorageMapPanel({ query }: { query: UseQueryResult<RepositoryStorage> }) {
  const storage = query.data
  const items = useMemo(() => toStorageMapItems(storage?.items ?? []), [storage])
  if (storage === undefined) {
    return query.isError ? (
      <div className="mb-8 flex flex-wrap items-center gap-3 text-sm text-muted-foreground">
        <p>{t('repos.map.failed')}</p>
        <Button variant="outline" size="sm" onClick={() => void query.refetch()}>
          {t('common.retry')}
        </Button>
      </div>
    ) : (
      <div className="mb-8">
        <Skeleton className="h-[9.375rem] w-full sm:h-[12.25rem]" />
        <Skeleton className="mt-3 h-5 w-64 max-w-full" />
      </div>
    )
  }
  const note = storage.complete
    ? undefined
    : t('repos.map.partial', { count: storage.items.length.toLocaleString() })
  return <StorageMap repositories={items} note={note} className="mb-8" />
}
