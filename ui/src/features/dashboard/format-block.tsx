import { Link } from '@tanstack/react-router'
import { useMemo, type ReactNode } from 'react'
import { BytesText } from '@/components/bytes-text'
import type { RepositoryStorage } from '@/features/repositories/api'
import { FormatSwatch, formatBlockClass, formatLabel } from '@/features/repositories/repo-meta'
import { t } from '@/i18n'
import { cn } from '@/lib/utils'
import { formatOverview, formatShare, type FormatOverview, type FormatRow } from './home-model'
import { HomeSection } from './home-section'

/** Shares become flex factors; factors that sum to less than 1 would leave space unused. */
const FLEX_SCALE = 100

const shareText = (row: FormatRow): string =>
  t('dashboard.formats.labelFormat', {
    format: formatLabel(row.format),
    share: formatShare(row.share),
  })

/**
 * One segment per format that has a share. The bar is a picture with a label that says the
 * shares in words; the links are in the table under it. A segment too narrow for the longest
 * name (the container query decides) carries none: a cut name reads worse than the color alone,
 * the table under the bar is its legend, and the tooltip still names it.
 */
function ShareBar({ overview }: { overview: FormatOverview }) {
  const rows = overview.rows.filter((row) => row.share > 0)
  const params = { formats: rows.map(shareText).join(', ') }
  const label =
    overview.basis === 'size'
      ? t('dashboard.formats.sizeLabel', params)
      : t('dashboard.formats.countLabel', params)
  return (
    <div role="img" aria-label={label} className="flex h-10 gap-0.5">
      {rows.map((row) => (
        <span
          key={row.format}
          title={shareText(row)}
          className={cn(
            '@container min-w-px basis-0 overflow-hidden',
            formatBlockClass(row.format),
          )}
          style={{ flexGrow: row.share * FLEX_SCALE }}
        >
          <span className="hidden truncate px-2 text-xs leading-10 font-semibold @min-[4.5rem]:block">
            {formatLabel(row.format)}
          </span>
        </span>
      ))}
    </div>
  )
}

function NumberHead({ children }: { children: ReactNode }) {
  return (
    <th scope="col" className="pl-4 text-right font-medium sm:w-1/5">
      {children}
    </th>
  )
}

function FormatTableRow({ row, sized }: { row: FormatRow; sized: boolean }) {
  return (
    <tr className="h-10 border-b border-border">
      <th scope="row" className="text-left font-semibold">
        <span className="flex items-center gap-2">
          <FormatSwatch format={row.format} />
          <Link to="/repositories" search={{ format: row.format }} className="text-link">
            {formatLabel(row.format)}
          </Link>
        </span>
      </th>
      <td className="pl-4 text-right">{row.count.toLocaleString()}</td>
      {sized ? (
        <>
          <td className="pl-4 text-right">
            <BytesText bytes={row.sizeBytes} />
          </td>
          <td className="pl-4 text-right text-muted-foreground">
            {row.sizeBytes === null ? '-' : formatShare(row.share)}
          </td>
        </>
      ) : null}
    </tr>
  )
}

function FormatTable({ overview }: { overview: FormatOverview }) {
  const sized = overview.basis === 'size'
  return (
    // On a phone the four columns fit only at their own widths, so the numbers get a fifth each
    // from the next step up. The links in the rows take the focus, so the keyboard can still
    // scroll a table that a long format name made too wide.
    <div className="overflow-x-auto">
      <table className="w-full whitespace-nowrap tabular-nums">
        <thead>
          <tr className="h-8 border-b border-border text-xs text-muted-foreground">
            <th scope="col" className="text-left font-medium">
              {t('dashboard.formats.format')}
            </th>
            <NumberHead>{t('dashboard.formats.repositories')}</NumberHead>
            {sized ? (
              <>
                <NumberHead>{t('dashboard.formats.size')}</NumberHead>
                <NumberHead>{t('dashboard.formats.share')}</NumberHead>
              </>
            ) : null}
          </tr>
        </thead>
        <tbody>
          {overview.rows.map((row) => (
            <FormatTableRow key={row.format} row={row} sized={sized} />
          ))}
        </tbody>
        <tfoot>
          <tr className="h-10 font-semibold">
            <th scope="row" className="text-left font-semibold">
              {t('dashboard.formats.total')}
            </th>
            <td className="pl-4 text-right">{overview.count.toLocaleString()}</td>
            {sized ? (
              <>
                <td className="pl-4 text-right">
                  <BytesText bytes={overview.totalBytes} />
                </td>
                <td className="pl-4 text-right font-normal text-muted-foreground">
                  {formatShare(1)}
                </td>
              </>
            ) : null}
          </tr>
        </tfoot>
      </table>
    </div>
  )
}

/** What the sizes leave out, in words: a sum that misses repositories must not look whole. */
function SizeNotes({ overview, listed }: { overview: FormatOverview; listed: number }) {
  if (overview.basis !== 'size' || (overview.complete && overview.withoutSize === 0)) return null
  return (
    <p className="text-muted-foreground">
      {overview.complete
        ? null
        : `${t('dashboard.formats.partial', { count: listed.toLocaleString() })} `}
      {overview.withoutSize > 0
        ? t('repos.summary.withoutSize', { count: overview.withoutSize })
        : null}
    </p>
  )
}

export interface FormatBlockProps {
  byFormat: Readonly<Record<string, number>>
  /** The repositories with their sizes. Undefined while they load and when they could not be read. */
  storage: RepositoryStorage | undefined
}

/**
 * What the repositories hold, by format. The counts come with the summary; the sizes are a
 * second request, and the block is complete without it: it then shares out the repositories.
 */
export function FormatBlock({ byFormat, storage }: FormatBlockProps) {
  const overview = useMemo(() => formatOverview(byFormat, storage), [byFormat, storage])
  return (
    <HomeSection
      title={t('dashboard.formats.title')}
      aside={
        <Link to="/repositories" className="text-link">
          {t('dashboard.formats.all')}
        </Link>
      }
    >
      {overview.rows.length === 0 ? (
        <p className="text-muted-foreground">{t('dashboard.formats.empty')}</p>
      ) : (
        <>
          <ShareBar overview={overview} />
          <FormatTable overview={overview} />
          <SizeNotes overview={overview} listed={storage?.items.length ?? 0} />
        </>
      )}
    </HomeSection>
  )
}
