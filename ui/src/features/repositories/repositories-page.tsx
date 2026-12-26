import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { Boxes, Plus } from 'lucide-react'
import { useMemo, useState } from 'react'
import { useInfinitePage } from '@/api/pagination'
import { DataTable, FilterBar, useTablePrefs, type FilterDef } from '@/components/data-table'
import { EmptyState } from '@/components/empty-state'
import { PageHeader } from '@/components/page-header'
import { Button } from '@/components/ui/button'
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import { usePermissions } from '@/features/auth/use-permissions'
import { ClientSetupPanel } from '@/features/client-setup/client-setup-panel'
import { useUrlTableState } from '@/hooks/use-url-table-state'
import { t } from '@/i18n'
import { repositoryListConfig, repositoryStorageQuery, type RepositoryView } from './api'
import { DeleteRepositoryDialog } from './delete-repository-dialog'
import { formatLabel } from './repo-meta'
import { buildColumns, largestSize } from './repository-columns'
import { StorageHeadline, StorageMapPanel } from './storage-overview'

const FILTER_IDS = ['q', 'format', 'repo_type', 'online'] as const
const FORMATS = ['maven2', 'npm', 'pypi', 'docker', 'oci', 'helm', 'raw', 'pub'] as const
const TYPES = ['hosted', 'proxy', 'group'] as const

function buildFilters(): FilterDef[] {
  return [
    {
      id: 'q',
      type: 'search',
      label: t('repos.filters.name'),
      placeholder: t('repos.filters.namePlaceholder'),
    },
    {
      id: 'format',
      type: 'select',
      label: t('repos.filters.format'),
      options: FORMATS.map((value) => ({ value, label: formatLabel(value) })),
    },
    {
      id: 'repo_type',
      type: 'select',
      label: t('repos.filters.type'),
      options: TYPES.map((value) => ({ value, label: t(`repos.type.${value}`) })),
    },
    {
      id: 'online',
      type: 'select',
      label: t('repos.filters.status'),
      options: [
        { value: 'true', label: t('status.online') },
        { value: 'false', label: t('status.offline') },
      ],
    },
  ]
}

/** The value of the status filter that selects offline repositories. */
const OFFLINE = 'false'

/**
 * The repository page: a summary sentence, the storage map and the list.
 *
 * The summary and the map are counted from one unfiltered request for every repository with its
 * statistics (`repositoryStorageQuery`), so they do not change with the filters of the list.
 * The list shows name with address and state, format, type, usage (component count and size
 * from `include=stats`) and more columns on a wide screen, the blob store among them for an
 * administrator only. Its filters, sort and page size are
 * in the address bar and server side; paging is by keyset ("load more"). The server sorts by
 * name and creation time only, so the list is not ordered by size: the size bars compare the
 * rows that are loaded. Row actions follow the repository's own `permissions`, so editing and
 * deleting are offered to administrators only.
 */
export function RepositoriesPage() {
  const url = useUrlTableState(FILTER_IDS)
  const { pageSize, setPageSize } = useTablePrefs('repositories')
  const permissions = usePermissions()
  const [setupFor, setSetupFor] = useState<string | null>(null)
  const [deleting, setDeleting] = useState<string | null>(null)

  const sort = url.sort ?? 'name'
  const list = useInfinitePage<RepositoryView>(
    repositoryListConfig({ ...url.filters, sort }, pageSize),
  )
  const storage = useQuery(repositoryStorageQuery)
  const maxBytes = useMemo(() => largestSize(list.items), [list.items])
  const columns = useMemo(
    () =>
      buildColumns(
        { onClientSetup: setSetupFor, onDelete: setDeleting },
        maxBytes,
        permissions.isAdmin,
      ),
    [maxBytes, permissions.isAdmin],
  )
  const filters = useMemo(buildFilters, [])

  const offlineOnly = url.filters.online === OFFLINE
  const headline = (
    <StorageHeadline
      query={storage}
      offlineOnly={offlineOnly}
      onToggleOffline={() => url.setFilter('online', offlineOnly ? null : OFFLINE)}
    />
  )

  const create = (
    <Button asChild>
      <Link to="/repositories/new">
        <Plus aria-hidden="true" />
        {t('repos.create')}
      </Link>
    </Button>
  )

  return (
    <>
      <PageHeader
        title={t('nav.items.repositories')}
        description={headline}
        actions={permissions.can.create_repository ? create : undefined}
      />
      <StorageMapPanel query={storage} />
      <DataTable<RepositoryView>
        tableId="repositories"
        label={t('nav.items.repositories')}
        columns={columns}
        rows={list.items}
        getRowId={(r) => r.id}
        isLoading={list.isLoading}
        error={list.isError ? list.error : undefined}
        onRetry={list.refetch}
        hasNextPage={list.hasNextPage}
        isLoadingMore={list.isLoadingMore}
        onLoadMore={list.loadMore}
        sort={sort}
        onSortChange={url.setSort}
        hasActiveFilters={url.hasActiveFilters}
        onClearFilters={url.clearFilters}
        pageSize={pageSize}
        onPageSizeChange={setPageSize}
        emptyState={
          <EmptyState
            icon={Boxes}
            title={
              permissions.can.create_repository
                ? t('repos.list.emptyAdminTitle')
                : t('repos.list.emptyUserTitle')
            }
            description={
              permissions.can.create_repository
                ? t('repos.list.emptyAdminBody')
                : t('repos.list.emptyUserBody')
            }
            action={permissions.can.create_repository ? create : undefined}
          />
        }
        toolbar={
          <FilterBar
            filters={filters}
            values={url.filters}
            onChange={url.setFilter}
            onClear={url.clearFilters}
          />
        }
      />

      <Sheet open={setupFor !== null} onOpenChange={(open) => !open && setSetupFor(null)}>
        <SheetContent side="right" className="sm:w-[40rem]">
          <SheetHeader className="border-b border-border p-4 pr-14">
            <SheetTitle>{t('repos.list.clientSetupTitle', { name: setupFor ?? '' })}</SheetTitle>
            <SheetDescription>{t('repos.list.clientSetupBody')}</SheetDescription>
          </SheetHeader>
          <div className="min-h-0 flex-1 overflow-y-auto p-4">
            {setupFor !== null ? <ClientSetupPanel repository={setupFor} hideTitle /> : null}
          </div>
        </SheetContent>
      </Sheet>
      <DeleteRepositoryDialog name={deleting} onClose={() => setDeleting(null)} />
    </>
  )
}
