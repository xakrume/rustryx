import { Link } from '@tanstack/react-router'
import { useId } from 'react'
import type { Permissions } from '@/features/auth/permissions'
import { usePermissions } from '@/features/auth/use-permissions'
import { t } from '@/i18n'
import { cn } from '@/lib/utils'

interface Shortcut {
  to:
    | '/search'
    | '/repositories'
    | '/upload'
    | '/admin/blob-stores'
    | '/admin/cleanup-policies'
    | '/admin/routing-rules'
    | '/admin/tokens'
    | '/admin/tasks'
    | '/admin/users'
  label: string
  /** False hides the link: the caller may not open the page. */
  allowed: boolean
}

function findLinks(): Shortcut[] {
  return [
    { to: '/search', label: t('dashboard.jobs.search'), allowed: true },
    { to: '/repositories', label: t('dashboard.jobs.repositories'), allowed: true },
  ]
}

function publishLinks({ can }: Permissions): Shortcut[] {
  return [
    { to: '/upload', label: t('dashboard.jobs.upload'), allowed: can.upload },
    { to: '/repositories', label: t('dashboard.jobs.setup'), allowed: true },
  ]
}

/** In reading order of a grid of two columns: what is stored on the left, who and when on the right. */
function runLinks({ hasArea, isAdmin }: Permissions): Shortcut[] {
  return [
    {
      to: '/admin/blob-stores',
      label: t('dashboard.jobs.blobStores'),
      allowed: hasArea('blobstores'),
    },
    { to: '/admin/tokens', label: t('dashboard.jobs.tokens'), allowed: hasArea('tokens') },
    { to: '/admin/cleanup-policies', label: t('dashboard.jobs.cleanup'), allowed: isAdmin },
    { to: '/admin/tasks', label: t('dashboard.jobs.tasks'), allowed: hasArea('tasks') },
    { to: '/admin/routing-rules', label: t('dashboard.jobs.routing'), allowed: isAdmin },
    { to: '/admin/users', label: t('dashboard.jobs.users'), allowed: hasArea('users') },
  ]
}

function Group({
  title,
  links,
  twoColumns = false,
}: {
  title: string
  links: readonly Shortcut[]
  twoColumns?: boolean
}) {
  const open = links.filter((link) => link.allowed)
  if (open.length === 0) return null
  return (
    <div className="flex flex-col gap-2">
      <h3 className="text-xs font-medium text-muted-foreground">{title}</h3>
      <ul className={cn('grid gap-x-4 gap-y-2', twoColumns && 'grid-cols-2')}>
        {open.map((link) => (
          <li key={link.label}>
            <Link to={link.to} search={{}} className="text-link">
              {link.label}
            </Link>
          </li>
        ))}
      </ul>
    </div>
  )
}

/** The jobs an engineer has on both a package manager and an image registry, on the screens that exist. */
export function Shortcuts() {
  const permissions = usePermissions()
  const headingId = useId()
  if (!permissions.authenticated) return null
  return (
    <section
      aria-labelledby={headingId}
      className="grid grid-cols-[repeat(auto-fit,minmax(12.5rem,1fr))] gap-x-10 gap-y-6 border-t border-border pt-6"
    >
      {/* Not shown: the rule and the place say it. Heading navigation still needs the level. */}
      <h2 id={headingId} className="sr-only">
        {t('dashboard.jobs.title')}
      </h2>
      <Group title={t('dashboard.jobs.find')} links={findLinks()} />
      <Group title={t('dashboard.jobs.publish')} links={publishLinks(permissions)} />
      <Group title={t('dashboard.jobs.run')} links={runLinks(permissions)} twoColumns />
    </section>
  )
}
