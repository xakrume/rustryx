import { Link } from '@tanstack/react-router'
import { Check, Circle } from 'lucide-react'
import { BytesText } from '@/components/bytes-text'
import { StatusBadge } from '@/components/status-badge'
import { usePermissions } from '@/features/auth/use-permissions'
import { Meter, quotaTone } from '@/features/components/meter'
import { t } from '@/i18n'
import {
  HEALTH_STATUS,
  quotaPercent,
  setupProgress,
  type SetupStep,
  type StoreUsage,
} from './home-model'
import { HomeSection } from './home-section'

/** "384 GiB of 1 TiB (38%)", or "7.6 GiB used, no quota". */
function UsageLine({ store, percent }: { store: StoreUsage; percent: number | null }) {
  return (
    <p className="text-muted-foreground">
      <BytesText bytes={store.used_bytes} />{' '}
      {store.quota_bytes === null ? (
        t('home.usedNoQuota')
      ) : (
        <>
          {t('dashboard.storageQuota', { quota: '' })}
          <BytesText bytes={store.quota_bytes} />
          {percent === null ? '' : ` (${percent}%)`}
        </>
      )}
    </p>
  )
}

function StoreItem({ store }: { store: StoreUsage }) {
  const percent = quotaPercent(store)
  return (
    <li className="flex flex-col gap-2 py-4 first:pt-0 last:pb-0">
      <div className="flex items-center justify-between gap-2">
        <span className="min-w-0 font-mono break-words">{store.blob_store}</span>
        {/* A mark only for a store that is reported unwell: no report is not a clean bill. */}
        {store.health === 'ok' ? null : (
          <StatusBadge
            status={HEALTH_STATUS[store.health] ?? 'unknown'}
            label={t(`dashboard.health.${store.health}`)}
          />
        )}
      </div>
      {percent === null ? null : (
        <Meter
          percent={percent}
          tone={quotaTone(percent)}
          label={t('home.usageOf', { name: store.blob_store })}
        />
      )}
      <UsageLine store={store} percent={percent} />
    </li>
  )
}

/** Usage per blob store; a store with a quota gets a meter and its percentage as text. */
export function BlobStoresBlock({ stores }: { stores: readonly StoreUsage[] }) {
  const permissions = usePermissions()
  return (
    <HomeSection
      title={t('dashboard.storage')}
      aside={
        permissions.hasArea('blobstores') ? (
          <Link to="/admin/blob-stores" className="text-link">
            {t('dashboard.manage')}
          </Link>
        ) : null
      }
    >
      {stores.length === 0 ? (
        <p className="text-muted-foreground">{t('dashboard.noStores')}</p>
      ) : (
        <ul className="divide-y divide-border">
          {stores.map((store) => (
            <StoreItem key={store.blob_store} store={store} />
          ))}
        </ul>
      )}
    </HomeSection>
  )
}

function SetupItem({ step }: { step: SetupStep }) {
  const label = t(`dashboard.checklist.${step.id}`)
  return (
    <li className="flex items-center gap-2">
      {step.done ? (
        <Check className="size-4 shrink-0 text-success-text" aria-hidden="true" />
      ) : (
        <Circle className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
      )}
      {/* The status is text as well as an icon: "Done" or "To do" for screen readers. */}
      <span className="sr-only">{step.done ? t('dashboard.done') : t('dashboard.todo')}: </span>
      {step.done ? (
        <span className="text-muted-foreground">{label}</span>
      ) : (
        <Link to={step.link} className="text-link underline">
          {label}
        </Link>
      )}
    </li>
  )
}

/** The first steps on a new node: what is left to do, then what is done. */
export function SetupBlock({ steps }: { steps: readonly SetupStep[] }) {
  const progress = setupProgress(steps)
  return (
    <HomeSection
      title={t('dashboard.setup')}
      aside={
        <span className="text-muted-foreground">
          {t('dashboard.setupProgress', { done: progress.done, total: steps.length })}
        </span>
      }
    >
      <ul className="flex flex-col gap-2">
        {progress.steps.map((step) => (
          <SetupItem key={step.id} step={step} />
        ))}
      </ul>
    </HomeSection>
  )
}
