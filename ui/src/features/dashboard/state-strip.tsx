import { Link } from '@tanstack/react-router'
import type { ReactNode } from 'react'
import { BytesText } from '@/components/bytes-text'
import { StatusBadge } from '@/components/status-badge'
import { usePermissions } from '@/features/auth/use-permissions'
import { t } from '@/i18n'
import type { DashboardSummary } from './api'
import { storesNote, storesUsedBytes, typeCounts, type StoreUsage } from './home-model'

/**
 * A cell draws its own 1px outline, and the outlines of neighbours meet in the 1px gap of the
 * grid. A last row that is not full therefore ends in plain page color, not in a gray hole.
 */
function Cell({ label, value, note }: { label: string; value: ReactNode; note: ReactNode }) {
  return (
    <div className="flex flex-col gap-2 bg-background px-6 py-4 shadow-[0_0_0_1px_var(--color-border)]">
      <dt className="text-xs font-medium text-muted-foreground">{label}</dt>
      <dd className="flex items-center gap-2 text-[1.75rem] leading-8 font-semibold tabular-nums">
        {value}
      </dd>
      <dd className="text-muted-foreground">{note}</dd>
    </div>
  )
}

/** The mark of a number that needs attention. Decoration: the link under it says what to do. */
function SignalSquare() {
  return <span aria-hidden="true" className="size-2 shrink-0 bg-signal" />
}

const NUMBER_LINK = 'underline-offset-4 hover:underline focus-visible:underline'
const NOTE_LINK = 'underline-offset-2 hover:underline focus-visible:underline'

/** "114 hosted, 7 proxy, 7 group": every type opens the list filtered by it. */
function TypesNote({ byType }: { byType: Readonly<Record<string, number>> }) {
  return (
    <>
      {typeCounts(byType).map((entry, index) => (
        <span key={entry.type}>
          {index > 0 ? ', ' : null}
          <Link to="/repositories" search={{ repo_type: entry.type }} className={NOTE_LINK}>
            {entry.text}
          </Link>
        </span>
      ))}
    </>
  )
}
const SIGNAL_LINK =
  'font-semibold text-signal-text underline-offset-2 hover:underline focus-visible:underline'

function RepositoriesCell({ summary }: { summary: DashboardSummary['repositories'] }) {
  const shown = summary.total.toLocaleString()
  return (
    <Cell
      label={t('dashboard.state.repositories')}
      value={
        <Link
          to="/repositories"
          aria-label={t('dashboard.state.repositoriesTotal', { count: summary.total, shown })}
          className={NUMBER_LINK}
        >
          {shown}
        </Link>
      }
      note={<TypesNote byType={summary.by_type} />}
    />
  )
}

function OfflineCell({ offline }: { offline: number }) {
  return (
    <Cell
      label={t('dashboard.state.offline')}
      value={
        <>
          {offline > 0 ? <SignalSquare /> : null}
          {offline.toLocaleString()}
        </>
      }
      note={
        offline > 0 ? (
          <Link to="/repositories" search={{ online: 'false' }} className={SIGNAL_LINK}>
            {t('dashboard.state.openOffline')}
          </Link>
        ) : (
          t('dashboard.state.noneOffline')
        )
      }
    />
  )
}

function StoresNote({ stores }: { stores: readonly StoreUsage[] }) {
  if (stores.length === 0) return t('dashboard.noStores')
  const note = storesNote(stores)
  if (note !== null) return <StatusBadge status={note.status} label={note.label} />
  // No word about health when nothing is reported wrong: silence of the server is not a
  // clean bill, and the space in use is what is known for certain.
  return (
    <>
      <BytesText bytes={storesUsedBytes(stores)} /> {t('dashboard.state.used')}
    </>
  )
}

function StoresCell({ stores }: { stores: readonly StoreUsage[] }) {
  const permissions = usePermissions()
  const shown = stores.length.toLocaleString()
  return (
    <Cell
      label={t('dashboard.storage')}
      value={
        permissions.hasArea('blobstores') ? (
          <Link
            to="/admin/blob-stores"
            aria-label={t('dashboard.state.storesTotal', { count: stores.length, shown })}
            className={NUMBER_LINK}
          >
            {shown}
          </Link>
        ) : (
          shown
        )
      }
      note={<StoresNote stores={stores} />}
    />
  )
}

function FailedRunsCell({ count }: { count: number }) {
  return (
    <Cell
      label={t('home.failedTasks')}
      value={
        <>
          <SignalSquare />
          {count.toLocaleString()}
        </>
      }
      note={
        <Link to="/admin/tasks" className={SIGNAL_LINK}>
          {t('home.openTasks')}
        </Link>
      }
    />
  )
}

/**
 * The state of the node in up to four numbers. A number the caller may not see has no cell, and
 * neither have failed runs while there are none: an empty list is not proof that nothing failed.
 */
export function StateStrip({ summary }: { summary: DashboardSummary }) {
  return (
    <section aria-label={t('dashboard.state.label')}>
      <dl className="grid grid-cols-[repeat(auto-fit,minmax(12.5rem,1fr))] gap-px overflow-hidden rounded-md border border-border">
        <RepositoriesCell summary={summary.repositories} />
        <OfflineCell offline={summary.repositories.offline} />
        {summary.storage ? <StoresCell stores={summary.storage} /> : null}
        {summary.failed_tasks && summary.failed_tasks.length > 0 ? (
          <FailedRunsCell count={summary.failed_tasks.length} />
        ) : null}
      </dl>
    </section>
  )
}
