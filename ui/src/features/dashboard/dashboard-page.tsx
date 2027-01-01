import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { KeyRound, Plus, RefreshCw, Upload } from 'lucide-react'
import { ErrorPanel } from '@/components/error-panel'
import { PageHeader } from '@/components/page-header'
import { Alert } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { usePermissions } from '@/features/auth/use-permissions'
import { repositoryStorageQuery, type RepositoryStorage } from '@/features/repositories/api'
import { useDelayedFlag } from '@/hooks/use-delayed-flag'
import { t } from '@/i18n'
import { formatDateTime } from '@/lib/format'
import { dashboardQuery, type DashboardSummary } from './api'
import { ActivityBlock, FailedRunsBlock } from './event-blocks'
import { FormatBlock } from './format-block'
import { UnavailableSection } from './home-section'
import { Shortcuts } from './shortcuts'
import { BlobStoresBlock, SetupBlock } from './side-blocks'
import { StateStrip } from './state-strip'

/** The two columns under the state: they stand under each other where both do not fit. */
const MAIN_COLUMN = 'min-w-0 flex-[2_1_30rem]'
const SIDE_COLUMN = 'min-w-0 flex-[1_1_17.5rem]'

function Notices({ summary }: { summary: DashboardSummary }) {
  return (
    <>
      {summary.public_only ? (
        <Alert variant="info">
          {t('dashboard.publicOnly')}{' '}
          <Link to="/login" className="font-medium underline underline-offset-2">
            {t('shell.userMenu.signIn')}
          </Link>
        </Alert>
      ) : null}
      {summary.degraded === true ? (
        <Alert variant="warning">
          {t('home.widgetsFailed')}{' '}
          <Link to="/admin/system/status" className="font-medium underline underline-offset-2">
            {t('shell.banners.degradedLink')}
          </Link>
        </Alert>
      ) : null}
    </>
  )
}

interface PartProps {
  summary: DashboardSummary
}

/**
 * A null part means "not for you" as well as "could not be read"; `degraded` is true only in
 * the second case, and only then does something stand in its place.
 */
function Missing({ summary, title }: PartProps & { title: string }) {
  return summary.degraded === true ? <UnavailableSection title={title} /> : null
}

function SetupPart({ summary }: PartProps) {
  const steps = summary.setup_checklist
  if (steps === null) return <Missing summary={summary} title={t('dashboard.setup')} />
  return steps.some((step) => !step.done) ? <SetupBlock steps={steps} /> : null
}

function FailedRunsPart({ summary }: PartProps) {
  const runs = summary.failed_tasks
  if (runs === null) return <Missing summary={summary} title={t('home.failedTasks')} />
  return runs.length > 0 ? <FailedRunsBlock runs={runs} /> : null
}

function ActivityPart({ summary }: PartProps) {
  const permissions = usePermissions()
  const events = summary.recent_activity
  if (events === null) return <Missing summary={summary} title={t('dashboard.recentActivity')} />
  return <ActivityBlock events={events} showAll={permissions.can.view_audit} />
}

function Overview({
  summary,
  storage,
  sizesAt,
}: PartProps & { storage: RepositoryStorage | undefined; sizesAt: number }) {
  return (
    <div className="flex flex-col gap-10">
      <div className="flex flex-col gap-4">
        <Notices summary={summary} />
        <StateStrip summary={summary} />
      </div>
      <div className="flex flex-wrap gap-10">
        <div className={MAIN_COLUMN}>
          <FormatBlock byFormat={summary.repositories.by_format} storage={storage} />
          {storage && storage.items.length > 0 && sizesAt > 0 ? (
            <time
              className="mt-3 block text-xs text-muted-foreground tabular-nums"
              dateTime={new Date(sizesAt).toISOString()}
            >
              {t('home.sizesReceived', { time: formatDateTime(new Date(sizesAt)) })}
            </time>
          ) : null}
        </div>
        {/* Without a side part the column is gone, and the formats take the whole width. */}
        <div className={`${SIDE_COLUMN} flex flex-col gap-10 empty:hidden`}>
          {summary.storage ? (
            <BlobStoresBlock stores={summary.storage} />
          ) : (
            <Missing summary={summary} title={t('dashboard.storage')} />
          )}
          <SetupPart summary={summary} />
        </div>
      </div>
      <FailedRunsPart summary={summary} />
      <ActivityPart summary={summary} />
      <Shortcuts />
    </div>
  )
}

/** The shape of the page while the summary loads: the state strip and the two columns. */
function OverviewSkeleton({ visible }: { visible: boolean }) {
  return (
    <div aria-busy="true" className="flex min-h-48 flex-col gap-10">
      {visible ? (
        <>
          <Skeleton className="h-32" />
          <div className="flex flex-wrap gap-10">
            <Skeleton className={`h-96 ${MAIN_COLUMN}`} />
            <Skeleton className={`h-96 ${SIDE_COLUMN}`} />
          </div>
        </>
      ) : null}
    </div>
  )
}

/** Quick actions of the home page: what a signed in user most often wants to do next. */
function QuickActions() {
  const permissions = usePermissions()
  return (
    <>
      {permissions.can.create_repository ? (
        <Button asChild>
          <Link to="/repositories/new">
            <Plus aria-hidden="true" />
            {t('repos.create')}
          </Link>
        </Button>
      ) : null}
      {permissions.can.upload ? (
        <Button asChild variant="outline">
          <Link to="/upload" search={{}}>
            <Upload aria-hidden="true" />
            {t('nav.items.upload')}
          </Link>
        </Button>
      ) : null}
      {permissions.can.create_personal_token ? (
        <Button asChild variant="outline">
          <Link to="/me/tokens">
            <KeyRound aria-hidden="true" />
            {t('home.createToken')}
          </Link>
        </Button>
      ) : null}
    </>
  )
}

export function DashboardPage() {
  const { data, dataUpdatedAt, isFetching, isPending, error, refetch } = useQuery(dashboardQuery)
  // Asked for next to the summary, not after it. Its failure is not an error of this page: the
  // format block then works from the counts of the summary.
  const storage = useQuery(repositoryStorageQuery)
  const refreshing = isFetching || storage.isFetching
  const showSkeleton = useDelayedFlag(isPending, 150)
  const permissions = usePermissions()
  return (
    <>
      <PageHeader
        title={t('pages.home')}
        description={
          data ? (
            <span className="flex flex-wrap items-center gap-x-2 text-xs tabular-nums">
              {dataUpdatedAt > 0 ? (
                <time dateTime={new Date(dataUpdatedAt).toISOString()}>
                  {t('home.summaryReceived', { time: formatDateTime(new Date(dataUpdatedAt)) })}
                </time>
              ) : null}
              <Button
                type="button"
                variant="ghost"
                size="sm"
                loading={refreshing}
                onClick={() => {
                  void refetch()
                  void storage.refetch()
                }}
              >
                {refreshing ? null : <RefreshCw aria-hidden="true" />}
                {t('home.refresh')}
              </Button>
            </span>
          ) : undefined
        }
        actions={permissions.authenticated ? <QuickActions /> : undefined}
      />
      {error && !data ? (
        <ErrorPanel
          error={error}
          onRetry={() => void refetch()}
          title={t('dashboard.loadFailed')}
        />
      ) : data ? (
        <>
          {error ? (
            <Alert className="mb-4" variant="warning">
              {t('home.refreshFailed')}
            </Alert>
          ) : null}
          {storage.isError ? (
            <Alert className="mb-4" variant="warning">
              {t('home.storageFailed')}
            </Alert>
          ) : null}
          <Overview
            summary={data}
            storage={storage.isError ? undefined : storage.data}
            sizesAt={storage.dataUpdatedAt}
          />
        </>
      ) : (
        <OverviewSkeleton visible={showSkeleton} />
      )}
    </>
  )
}
