import { useQuery } from '@tanstack/react-query'
import { useNavigate, useParams } from '@tanstack/react-router'
import { Lock } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { clientSetupKeys } from '@/features/client-setup/api'
import { ConflictDialog } from '@/components/conflict-dialog'
import { ErrorPanel } from '@/components/error-panel'
import { ForbiddenPanel } from '@/components/forbidden-panel'
import { Form, useZodForm } from '@/components/form/form'
import { UnsavedChangesGuard } from '@/components/form/unsaved-changes-guard'
import { Alert } from '@/components/ui/alert'
import { BytesText } from '@/components/bytes-text'
import { Button } from '@/components/ui/button'
import { Textarea } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { RelativeTime } from '@/components/relative-time'
import { describeNeed } from '@/features/auth/permissions'
import { useUpdateResource } from '@/hooks/use-update-resource'
import { getCsrfToken } from '@/api/csrf'
import { t } from '@/i18n'
import { toast } from '@/lib/toast-store'
import {
  fetchRepository,
  hasSettings,
  patchRepository,
  repositoryKeys,
  repositoryQuery,
  useRepositoryAction,
  type RepositoryView,
  type RepositoryWithSettings,
} from './api'
import { DeleteRepositoryDialog } from './delete-repository-dialog'
import { RepositoryFields, useFormatInfo } from './form/fields'
import {
  applyServerErrors,
  repositoryFormSchema,
  toPatch,
  valuesFromRepository,
  type RepositoryFormValues,
} from './form/values'
import { FormatBadge, RepoTypeBadge, UpstreamBadge } from './repo-meta'

function Locked({ repo }: { repo: RepositoryView }) {
  return (
    <section className="space-y-2 rounded-xl border border-border bg-card p-4">
      <h2 className="flex items-center gap-2 text-base font-semibold">
        <Lock className="size-4 text-muted-foreground" aria-hidden="true" />
        {t('repoForm.locked.title')}
      </h2>
      <p className="text-sm text-muted-foreground">{t('repoForm.locked.body')}</p>
      <dl className="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-[auto_1fr]">
        <dt className="text-muted-foreground">{t('repoForm.identity.name')}</dt>
        <dd className="font-mono">{repo.name}</dd>
        <dt className="text-muted-foreground">{t('repoForm.identity.format')}</dt>
        <dd>
          <FormatBadge format={repo.format} />
        </dd>
        <dt className="text-muted-foreground">{t('repoForm.identity.type')}</dt>
        <dd>
          <RepoTypeBadge type={repo.repo_type} />
        </dd>
      </dl>
    </section>
  )
}

type SyncView = {
  status: string
  packages_total: number
  packages_skipped: number
  packages_fetched: number
  packages_failed: number
  packages_excluded: number
  bytes_stored: number
  error: string | null
}

async function readSync(name: string, method: 'GET' | 'POST' | 'DELETE'): Promise<SyncView> {
  const headers = new Headers({ Accept: 'application/json' })
  if (method !== 'GET') {
    const csrf = getCsrfToken()
    if (csrf) headers.set('x-csrf-token', csrf)
  }
  const response = await fetch(`/api/v1/repositories/${encodeURIComponent(name)}/actions/sync`, {
    method,
    credentials: 'include',
    headers,
  })
  if (!response.ok) {
    throw new Error(String(response.status))
  }
  return (await response.json()) as SyncView
}

function UpstreamActions({ repo }: { repo: RepositoryView }) {
  const actions = useRepositoryAction(repo.name)
  const upstream = repo.upstream
  const blocked = upstream?.state === 'blocked'
  const mirrorProxy =
    repo.repo_type === 'proxy' &&
    (repo.format === 'rpm' || repo.format === 'apt' || repo.format === 'apk')
  const [sync, setSync] = useState<SyncView | null>(null)
  useEffect(() => {
    if (!mirrorProxy) return undefined
    let stop = false
    const tick = () => {
      readSync(repo.name, 'GET')
        .then((view) => {
          if (!stop) setSync(view)
        })
        .catch(() => undefined)
    }
    tick()
    const timer = window.setInterval(tick, 2000)
    return () => {
      stop = true
      window.clearInterval(timer)
    }
  }, [repo.name, mirrorProxy])
  return (
    <section className="space-y-3 rounded-xl border border-border bg-card p-4">
      <h2 className="text-base font-semibold">{t('repoForm.upstream.title')}</h2>
      {upstream ? (
        <p className="flex flex-wrap items-center gap-2 text-sm">
          <UpstreamBadge state={upstream.state} />
          {upstream.last_error_code ? (
            <span>
              {t('repoForm.upstream.lastError')}{' '}
              <code className="font-mono">{upstream.last_error_code}</code>
            </span>
          ) : null}
          {upstream.last_checked_at ? (
            <span className="text-muted-foreground">
              {t('repoForm.upstream.checked')} <RelativeTime value={upstream.last_checked_at} />
            </span>
          ) : null}
        </p>
      ) : null}
      <p className="text-sm text-muted-foreground">{t('repoForm.upstream.body')}</p>
      <div className="flex flex-wrap gap-2">
        <Button
          variant="outline"
          loading={actions.invalidateCache.isPending}
          onClick={() =>
            actions.invalidateCache.mutate(undefined, {
              onSuccess: () =>
                toast.success(t('repoForm.upstream.invalidated', { name: repo.name })),
              onError: (error) => toast.apiError(error, t('repoForm.upstream.invalidateFailed')),
            })
          }
        >
          {t('repoForm.upstream.invalidate')}
        </Button>
        <Button
          variant="outline"
          loading={actions.setBlocked.isPending}
          onClick={() =>
            actions.setBlocked.mutate(!blocked, {
              onSuccess: () =>
                toast.success(
                  blocked
                    ? t('repoForm.upstream.unblocked', { name: repo.name })
                    : t('repoForm.upstream.blocked', { name: repo.name }),
                ),
              onError: (error) => toast.apiError(error, t('repoForm.upstream.blockFailed')),
            })
          }
        >
          {blocked ? t('repoForm.upstream.unblock') : t('repoForm.upstream.block')}
        </Button>
        {mirrorProxy ? (
          <Button
            variant="outline"
            loading={sync?.status === 'running' || sync?.status === 'stopping'}
            disabled={sync?.status === 'running' || sync?.status === 'stopping'}
            onClick={() => {
              readSync(repo.name, 'POST')
                .then((view) => {
                  setSync(view)
                  if (view.status === 'succeeded') {
                    toast.success(t('repoForm.upstream.syncDone', { name: repo.name }))
                  }
                })
                .catch(() => toast.apiError(new Error('sync'), t('repoForm.upstream.syncFailed')))
            }}
          >
            {sync?.status === 'running' || sync?.status === 'stopping'
              ? t('repoForm.upstream.syncing')
              : t('repoForm.upstream.sync')}
          </Button>
        ) : null}
        {mirrorProxy && (sync?.status === 'running' || sync?.status === 'stopping') ? (
          <Button
            variant="outline"
            disabled={sync.status === 'stopping'}
            onClick={() => {
              readSync(repo.name, 'DELETE')
                .then((view) => {
                  setSync(view)
                  toast.success(t('repoForm.upstream.syncStopped', { name: repo.name }))
                })
                .catch(() => toast.apiError(new Error('sync'), t('repoForm.upstream.syncFailed')))
            }}
          >
            {sync.status === 'stopping'
              ? t('repoForm.upstream.syncStopping')
              : t('repoForm.upstream.syncStop')}
          </Button>
        ) : null}
      </div>
      {mirrorProxy && sync && sync.status !== 'idle' ? (
        <p className="text-sm text-muted-foreground">
          {t('repoForm.upstream.syncProgress', {
            fetched: sync.packages_fetched,
            skipped: sync.packages_skipped,
            failed: sync.packages_failed,
            excluded: sync.packages_excluded ?? 0,
            total: sync.packages_total,
          })}{' '}
          <BytesText bytes={sync.bytes_stored} /> {t('repoForm.upstream.syncStored')}
          {sync.error ? ` ${sync.error}` : ''}
        </p>
      ) : null}
      {mirrorProxy ? <SyncFilterEditor name={repo.name} /> : null}
    </section>
  )
}

type SyncFilter = { include: string[]; exclude: string[] }

async function readFilter(
  name: string,
  method: 'GET' | 'PUT',
  body?: SyncFilter,
): Promise<SyncFilter> {
  const headers = new Headers({ Accept: 'application/json' })
  if (method !== 'GET') {
    headers.set('Content-Type', 'application/json')
    const csrf = getCsrfToken()
    if (csrf) headers.set('x-csrf-token', csrf)
  }
  const response = await fetch(
    `/api/v1/repositories/${encodeURIComponent(name)}/actions/sync-filter`,
    {
      method,
      credentials: 'include',
      headers,
      body: body ? JSON.stringify(body) : undefined,
    },
  )
  if (!response.ok) throw new Error(String(response.status))
  return (await response.json()) as SyncFilter
}

function lines(value: string): string[] {
  return value
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
}

function SyncFilterEditor({ name }: { name: string }) {
  const [include, setInclude] = useState('')
  const [exclude, setExclude] = useState('')
  const [saving, setSaving] = useState(false)
  useEffect(() => {
    let stop = false
    readFilter(name, 'GET')
      .then((filter) => {
        if (stop) return
        setInclude(filter.include.join('\n'))
        setExclude(filter.exclude.join('\n'))
      })
      .catch(() => undefined)
    return () => {
      stop = true
    }
  }, [name])
  return (
    <div className="space-y-2">
      <h3 className="text-sm font-semibold">{t('repoForm.upstream.filterTitle')}</h3>
      <p className="text-sm text-muted-foreground">{t('repoForm.upstream.filterBody')}</p>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="space-y-1 text-sm">
          <span className="font-medium">{t('repoForm.upstream.filterInclude')}</span>
          <Textarea
            value={include}
            placeholder={t('repoForm.upstream.filterIncludePlaceholder')}
            onChange={(event) => setInclude(event.target.value)}
          />
        </label>
        <label className="space-y-1 text-sm">
          <span className="font-medium">{t('repoForm.upstream.filterExclude')}</span>
          <Textarea
            value={exclude}
            placeholder={t('repoForm.upstream.filterExcludePlaceholder')}
            onChange={(event) => setExclude(event.target.value)}
          />
        </label>
      </div>
      <Button
        variant="outline"
        loading={saving}
        onClick={() => {
          setSaving(true)
          readFilter(name, 'PUT', { include: lines(include), exclude: lines(exclude) })
            .then((filter) => {
              setInclude(filter.include.join('\n'))
              setExclude(filter.exclude.join('\n'))
              toast.success(t('repoForm.upstream.filterSaved', { name }))
            })
            .catch(() => toast.apiError(new Error('filter'), t('repoForm.upstream.filterFailed')))
            .finally(() => setSaving(false))
        }}
      >
        {t('repoForm.upstream.filterSave')}
      </Button>
    </div>
  )
}

function DangerZone({ repo }: { repo: RepositoryView }) {
  const [open, setOpen] = useState(false)
  const navigate = useNavigate()
  return (
    <section className="space-y-2 rounded-lg border border-destructive bg-card p-4">
      <h2 className="text-base font-semibold text-destructive-text">
        {t('repoForm.danger.title')}
      </h2>
      <p className="text-sm text-muted-foreground">{t('repoForm.danger.body')}</p>
      <Button variant="destructive" onClick={() => setOpen(true)}>
        {t('repoForm.danger.delete')}
      </Button>
      <DeleteRepositoryDialog
        name={open ? repo.name : null}
        onClose={() => setOpen(false)}
        onDeleted={() => void navigate({ to: '/repositories' })}
      />
    </section>
  )
}

/**
 * Repository settings: the same form as the create wizard (step 2), pre-filled, with the fields
 * that cannot change after creation locked and explained. Saving sends a merge patch of the
 * changed fields with the ETag that was read (`If-Match`); a 412 opens the three way dialog
 * and a 409 (a group cycle) names the conflict. Leaving with unsaved edits asks first.
 */
export function RepositorySettingsPage() {
  const { name } = useParams({ from: '/_app/repositories/$name/settings' })
  const query = useQuery(repositoryQuery(name))
  const repo = query.data?.data
  const { info, fields } = useFormatInfo(repo?.format ?? '')

  if (repo === undefined || info === undefined) {
    return query.error ? (
      <ErrorPanel error={query.error} onRetry={() => void query.refetch()} />
    ) : (
      <div aria-busy="true" className="space-y-3">
        <Skeleton className="h-32" />
        <Skeleton className="h-48" />
      </div>
    )
  }
  // The server decides who gets the settings; without them there is nothing to edit.
  if (!hasSettings(repo)) return <ForbiddenPanel privilege={describeNeed('admin')} />
  return <SettingsForm repo={repo} etag={query.data?.etag ?? null} fields={fields} />
}

function SettingsForm({
  repo,
  etag,
  fields,
}: {
  repo: RepositoryWithSettings
  etag: string | null
  fields: ReturnType<typeof useFormatInfo>['fields']
}) {
  const initial = useMemo(() => valuesFromRepository(repo, fields), [repo, fields])
  const initialRef = useRef(initial)
  const form = useZodForm<RepositoryFormValues>(repositoryFormSchema('edit'), {
    defaultValues: initial,
  })
  const { reset } = form
  const isDirty = form.formState.isDirty

  // A new server version (after a save, a reload, or another tab) replaces the form values,
  // unless the user is mid edit: then their edit stays until they save, discard or reload.
  useEffect(() => {
    initialRef.current = initial
    if (!form.formState.isDirty) reset(initial)
    // `etag` is the version marker: a refetch with the same content must not reset a dirty form.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [etag])

  const update = useUpdateResource<RepositoryView, RepositoryFormValues>({
    queryKey: repositoryKeys.detail(repo.name),
    resourceName: t('repos.resource', { name: repo.name }),
    update: (values, currentEtag) =>
      patchRepository(repo.name, toPatch(values, initialRef.current, fields), currentEtag),
    fetchCurrent: () => fetchRepository(repo.name),
    invalidate: [repositoryKeys.all, clientSetupKeys.all],
    copyChanges: (values) => JSON.stringify(toPatch(values, initialRef.current, fields), null, 2),
    onSuccess: (saved) => {
      if (hasSettings(saved)) reset(valuesFromRepository(saved, fields))
      toast.success(t('repoForm.saved', { name: saved.name }))
    },
    onError: (error) => {
      if (!applyServerErrors(form, error).applied) {
        toast.apiError(error, t('repoForm.saveFailed'))
      }
    },
  })

  function save(values: RepositoryFormValues): void {
    const patch = toPatch(values, initialRef.current, fields)
    if (Object.keys(patch).length === 0) {
      toast.info(t('repoForm.noChanges'))
      return
    }
    update.mutate(values)
  }

  return (
    <div className="space-y-4">
      <h2 className="sr-only">{t('repos.tabs.settings')}</h2>
      <Form
        form={form}
        onSubmit={save}
        aria-label={t('repoForm.formLabel', { name: repo.name })}
        className="space-y-4"
      >
        <UnsavedChangesGuard when={isDirty} />
        <Locked repo={repo} />
        <RepositoryFields
          mode="edit"
          self={repo.name}
          hasStoredAuth={repo.proxy?.auth != null}
          blobStoreName={repo.blob_store.name}
        />
        <div className="flex flex-wrap items-center gap-2 border-t border-border pt-4">
          <Button type="submit" disabled={!isDirty} loading={update.isPending}>
            {t('common.save')}
          </Button>
          <Button
            variant="outline"
            disabled={!isDirty || update.isPending}
            onClick={() => reset(initial)}
          >
            {t('repoForm.discard')}
          </Button>
          {!isDirty ? (
            <span className="text-sm text-muted-foreground">{t('repoForm.nothingToSave')}</span>
          ) : null}
        </div>
      </Form>
      {repo.repo_type === 'proxy' ? <UpstreamActions repo={repo} /> : null}
      <DangerZone repo={repo} />
      <ConflictDialog
        {...update.conflict}
        onReload={() => {
          // "Reload" means: drop my edit and show what the server has now.
          reset(initialRef.current)
          update.conflict.onReload()
        }}
      />
      {repo.permissions.admin ? null : <Alert variant="warning">{t('repoForm.readOnly')}</Alert>}
    </div>
  )
}
