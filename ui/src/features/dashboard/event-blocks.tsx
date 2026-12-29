import { Link } from '@tanstack/react-router'
import { RelativeTime } from '@/components/relative-time'
import { StatusBadge } from '@/components/status-badge'
import { t } from '@/i18n'
import type { DashboardSummary } from './api'
import { HomeSection, RuledList, RuledRow } from './home-section'

type Run = NonNullable<DashboardSummary['failed_tasks']>[number]
type Event = NonNullable<DashboardSummary['recent_activity']>[number]

/** Task runs that failed: only shown when there are some, with the code and a link to the tasks. */
export function FailedRunsBlock({ runs }: { runs: readonly Run[] }) {
  return (
    <HomeSection
      title={t('home.failedTasks')}
      aside={
        <Link to="/admin/tasks" className="text-link">
          {t('home.openTasks')}
        </Link>
      }
    >
      <RuledList>
        {runs.map((run) => (
          <RuledRow key={run.id}>
            <StatusBadge status="error" label={t('home.failed')} />
            {run.error_code ? <span className="font-mono">{run.error_code}</span> : null}
            <RelativeTime
              value={run.finished_at ?? run.queued_at}
              className="ml-auto text-muted-foreground"
            />
          </RuledRow>
        ))}
      </RuledList>
    </HomeSection>
  )
}

export function ActivityBlock({ events, showAll }: { events: readonly Event[]; showAll: boolean }) {
  return (
    <HomeSection
      title={t('dashboard.recentActivity')}
      aside={
        showAll ? (
          <Link to="/admin/audit" className="text-link">
            {t('home.viewAudit')}
          </Link>
        ) : null
      }
    >
      {events.length === 0 ? (
        <p className="text-muted-foreground">{t('dashboard.noActivity')}</p>
      ) : (
        <RuledList>
          {events.map((event) => (
            <RuledRow key={event.id}>
              <RelativeTime value={event.at} className="w-28 text-muted-foreground" />
              <span className="font-mono">{event.action}</span>
              <span className="text-muted-foreground">{event.actor_name}</span>
              {event.target ? <span className="font-mono">{event.target}</span> : null}
              <StatusBadge
                status={event.outcome === 'success' ? 'ok' : 'error'}
                label={event.outcome}
                className="ml-auto"
              />
            </RuledRow>
          ))}
        </RuledList>
      )}
    </HomeSection>
  )
}
