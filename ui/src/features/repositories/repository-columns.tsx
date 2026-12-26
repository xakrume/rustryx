import { Link } from '@tanstack/react-router'
import { MoreHorizontal } from 'lucide-react'
import { BytesText } from '@/components/bytes-text'
import { CopyButton } from '@/components/copy-button'
import type { AnyColumnDef } from '@/components/data-table'
import { RelativeTime } from '@/components/relative-time'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { t } from '@/i18n'
import { cn } from '@/lib/utils'
import { hasSettings, type RepositoryView } from './api'
import { HealthCell } from './health-cell'
import { FormatBadge, ProblemWords, RepoTypeBadge, formatFillClass } from './repo-meta'

export interface RowActions {
  onClientSetup: (name: string) => void
  onDelete: (name: string) => void
}

/** The shortest size bar, in percent of the column: a small repository still shows a mark. */
const MIN_BAR_PERCENT = 3

function RowMenu({ repo, actions }: { repo: RepositoryView; actions: RowActions }) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          variant="ghost"
          size="icon"
          aria-label={t('repos.list.actionsFor', { name: repo.name })}
        >
          <MoreHorizontal aria-hidden="true" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent>
        <DropdownMenuItem asChild>
          <Link to="/repositories/$name" params={{ name: repo.name }}>
            {t('repos.list.open')}
          </Link>
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={() => actions.onClientSetup(repo.name)}>
          {t('repos.list.clientSetup')}
        </DropdownMenuItem>
        {repo.permissions.admin ? (
          <>
            <DropdownMenuItem asChild>
              <Link to="/repositories/$name/settings" params={{ name: repo.name }}>
                {t('common.edit')}
              </Link>
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem onSelect={() => actions.onDelete(repo.name)}>
              <span className="text-destructive-text">{t('common.delete')}</span>
            </DropdownMenuItem>
          </>
        ) : null}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

/**
 * The name as the link, the state in words next to it only when something is wrong, and the
 * address clients use under it. The link holds the name alone, so its accessible name is the
 * repository name. The copy button gives way on a narrow table; the row menu stays.
 */
function NameCell({ repo }: { repo: RepositoryView }) {
  return (
    <div className="flex min-w-0 items-center gap-1 py-2 pr-1">
      <div className="min-w-0 flex-1">
        <div className="flex min-w-0 flex-wrap items-baseline gap-x-2.5">
          <Link
            to="/repositories/$name"
            params={{ name: repo.name }}
            title={repo.name}
            className="focus-inset max-w-full truncate text-base leading-6 text-link"
          >
            {repo.name}
          </Link>
          <ProblemWords repo={repo} className="text-[0.8125rem] leading-6" />
        </div>
        <div
          className="truncate font-mono text-xs leading-5 text-muted-foreground"
          title={repo.url}
        >
          {repo.url}
        </div>
      </div>
      <span className="hidden shrink-0 @lg:inline-flex">
        <CopyButton value={repo.url} what={t('repos.copyUrlOf', { name: repo.name })} />
      </span>
    </div>
  )
}

/** The size with a thin bar under it: the repository against the largest one in the list. */
function SizeCell({ repo, maxBytes }: { repo: RepositoryView; maxBytes: number }) {
  const bytes = repo.stats?.size_bytes
  const percent =
    typeof bytes === 'number' && bytes > 0 && maxBytes > 0
      ? Math.min(100, Math.max(MIN_BAR_PERCENT, (bytes / maxBytes) * 100))
      : 0
  return (
    <div className="min-w-16 py-2 @xl:min-w-28">
      <BytesText bytes={bytes} />
      <span
        aria-hidden="true"
        className={cn('mt-1.5 ml-auto block h-[3px]', formatFillClass(repo.format))}
        style={{ width: `${percent}%` }}
      />
    </div>
  )
}

/** The largest size among the loaded rows: the full width of the size bars. */
export function largestSize(rows: readonly RepositoryView[]): number {
  return rows.reduce((max, repo) => Math.max(max, repo.stats?.size_bytes ?? 0), 0)
}

/**
 * Columns of the repository list. Name and size always show; the others join as the table gets
 * wider (container queries, see DataTable). `maxBytes` scales the size bars. `withSettings` adds
 * the columns whose values the server sends to an administrator only.
 */
export function buildColumns(
  actions: RowActions,
  maxBytes: number,
  withSettings: boolean,
): AnyColumnDef<RepositoryView>[] {
  const blobStore: AnyColumnDef<RepositoryView> = {
    id: 'blob_store',
    header: t('repos.columns.blobStore'),
    meta: { label: t('repos.columns.blobStore'), showFrom: '7xl' },
    cell: ({ row }) =>
      hasSettings(row.original) ? (
        <span className="font-mono">{row.original.blob_store.name}</span>
      ) : null,
  }
  return [
    {
      accessorKey: 'name',
      header: t('repos.columns.name'),
      meta: { label: t('repos.columns.name'), sortKey: 'name', hideable: false, fluid: true },
      cell: ({ row }) => <NameCell repo={row.original} />,
    },
    {
      id: 'format',
      header: t('repos.columns.format'),
      meta: { label: t('repos.columns.format'), showFrom: 'lg' },
      cell: ({ row }) => <FormatBadge format={row.original.format} />,
    },
    {
      id: 'type',
      header: t('repos.columns.type'),
      meta: { label: t('repos.columns.type'), showFrom: '2xl' },
      cell: ({ row }) => <RepoTypeBadge type={row.original.repo_type} />,
    },
    {
      id: 'components',
      header: t('repos.columns.components'),
      meta: { label: t('repos.columns.components'), align: 'right', showFrom: '3xl' },
      cell: ({ row }) => (
        <span className="text-muted-foreground">
          {row.original.stats ? row.original.stats.component_count.toLocaleString() : '-'}
        </span>
      ),
    },
    {
      id: 'size',
      header: t('repos.columns.size'),
      meta: { label: t('repos.columns.size'), align: 'right' },
      cell: ({ row }) => <SizeCell repo={row.original} maxBytes={maxBytes} />,
    },
    {
      accessorKey: 'created_at',
      header: t('repos.columns.created'),
      meta: { label: t('repos.columns.created'), sortKey: 'created_at', showFrom: '5xl' },
      cell: ({ row }) => <RelativeTime value={row.original.created_at} />,
    },
    {
      id: 'health',
      header: t('repos.columns.health'),
      meta: { label: t('repos.columns.health'), showFrom: '6xl' },
      cell: ({ row }) => <HealthCell health={row.original.health} />,
    },
    ...(withSettings ? [blobStore] : []),
    {
      id: 'actions',
      header: () => <span className="sr-only">{t('repos.columns.actions')}</span>,
      enableHiding: false,
      meta: { hideable: false, className: 'w-10' },
      cell: ({ row }) => <RowMenu repo={row.original} actions={actions} />,
    },
  ]
}
