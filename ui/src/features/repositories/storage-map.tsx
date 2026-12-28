import { Link } from '@tanstack/react-router'
import { useMemo, type CSSProperties, type ReactNode } from 'react'
import { t } from '@/i18n'
import { formatBytes } from '@/lib/format'
import { cn } from '@/lib/utils'
import type { RepositoryView } from './api'
import {
  FormatSwatch,
  formatBlockClass,
  formatLabel,
  needsAttention,
  repositoryProblems,
} from './repo-meta'
import {
  layoutStorageMap,
  type MapBlock,
  type MapColumn,
  type MapEntry,
  type MapRect,
} from './storage-map-layout'

/** What the map shows of a repository: its place (format, size) and its state. */
export interface StorageMapItem extends MapEntry {
  online: boolean
  upstream: RepositoryView['upstream']
}

export function toStorageMapItems(repositories: readonly RepositoryView[]): StorageMapItem[] {
  return repositories.map((repo) => ({
    name: repo.name,
    format: repo.format,
    sizeBytes: repo.stats?.size_bytes ?? null,
    online: repo.online,
    upstream: repo.upstream,
  }))
}

/** Shares become flex factors; factors that sum to less than 1 would leave space unused. */
const FLEX_SCALE = 100

/** A fraction of the column as a CSS percentage, short enough to read in the markup. */
const percent = (fraction: number): string => `${Number((fraction * 100).toFixed(4))}%`

function place(rect: MapRect): CSSProperties {
  return {
    left: percent(rect.x),
    top: percent(rect.y),
    width: percent(rect.w),
    height: percent(rect.h),
  }
}

/**
 * A block sits in its column by percentages. Its right and bottom borders are in the page color:
 * they are the 1px gaps of the map. The block is a container, so its label can follow its width.
 */
const BLOCK =
  '@container absolute overflow-hidden border-r border-b border-background text-[0.8125rem] leading-[1.3]'

/** The corner flag of a block that needs attention. It shrinks with a small block. */
function Flag() {
  return (
    <span
      data-flag=""
      className="absolute top-0 right-0 size-[1.125rem] max-h-[60%] max-w-[60%] bg-signal [clip-path:polygon(0_0,100%_0,100%_100%)]"
    />
  )
}

/** The words a pointer gets on a block: name, format, size and, when something is wrong, state. */
function blockTitle(block: MapBlock<StorageMapItem>): string {
  const { entry } = block
  const state = repositoryProblems(entry)
    .map((problem) => problem.label)
    .join(', ')
  const params = {
    name: entry.name,
    format: formatLabel(entry.format),
    size: formatBytes(block.sizeBytes),
  }
  return state === ''
    ? t('repos.map.block', params)
    : t('repos.map.blockWithState', { ...params, state })
}

function Block({ block }: { block: MapBlock<StorageMapItem> }) {
  const { entry } = block
  return (
    <div
      data-block=""
      title={blockTitle(block)}
      className={cn(BLOCK, formatBlockClass(entry.format))}
      style={place(block.rect)}
    >
      {needsAttention(entry) ? <Flag /> : null}
      {block.showLabel ? (
        // The layout says the block is large on a wide map; the container query says whether
        // it is wide enough for a name on this screen. The lower map of a narrow screen has
        // room for the name only.
        <span className="hidden px-2 pt-1 @min-[5.5rem]:block">
          <span className="block truncate font-semibold">{entry.name}</span>
          <span className="hidden truncate tabular-nums sm:block">
            {formatBytes(block.sizeBytes)}
          </span>
        </span>
      ) : null}
    </div>
  )
}

/** Hidden from assistive technology: the label of the map and the legend say it in words. */
function Column({ column }: { column: MapColumn<StorageMapItem> }) {
  return (
    <div
      aria-hidden="true"
      data-format={column.format}
      className="relative min-w-px basis-0"
      style={{ flexGrow: column.share * FLEX_SCALE }}
    >
      {column.blocks.map((block) => (
        <Block key={block.entry.name} block={block} />
      ))}
    </div>
  )
}

/** A format and its total in words, for example "Docker 48 GiB". */
function formatTotal(column: MapColumn<StorageMapItem>): string {
  const params = { format: formatLabel(column.format), size: formatBytes(column.sizeBytes) }
  return t('repos.map.labelFormat', params)
}

/** The map in words: the total of every format and how many blocks carry a flag. */
function mapLabel(columns: readonly MapColumn<StorageMapItem>[]): string {
  const label = t('repos.map.label', { formats: columns.map(formatTotal).join(', ') })
  const blocks = columns.flatMap((column) => column.blocks)
  const flagged = blocks.filter((block) => needsAttention(block.entry)).length
  if (flagged === 0) return label
  return `${label} ${t('repos.map.flagged', { count: flagged })}`
}

/** The formats of the map with their totals. Every entry opens the list filtered by its format. */
function Legend({ columns }: { columns: readonly MapColumn<StorageMapItem>[] }) {
  return (
    <ul aria-label={t('repos.map.legend')} className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-sm">
      {columns.map((column) => {
        const label = formatLabel(column.format)
        const size = formatBytes(column.sizeBytes)
        return (
          <li key={column.format}>
            <Link
              to="/repositories"
              search={{ format: column.format }}
              title={t('repos.map.legendLink', { format: label })}
              className="group inline-flex min-h-6 items-center gap-2 rounded-sm font-semibold"
            >
              <FormatSwatch format={column.format} />
              <span className="group-hover:underline">{label}</span>{' '}
              <span className="font-normal text-muted-foreground tabular-nums">{size}</span>
            </Link>
          </li>
        )
      })}
    </ul>
  )
}

export interface StorageMapProps {
  repositories: readonly StorageMapItem[]
  /** A line under the legend, for example that the map covers only part of the repositories. */
  note?: ReactNode
  className?: string
}

/**
 * The storage map: one column per format, as wide as the format's share of the stored bytes,
 * and in a column every repository that holds bytes as a rectangle of its share (see
 * storage-map-layout.ts). The map is a picture, not navigation: assistive technology gets one
 * image whose label gives the totals per format, and the blocks only add a tooltip for a
 * pointer. The legend under it is the control: every format is a link to the list filtered by
 * that format, and the list holds every repository with its state in words. Renders nothing
 * when no repository holds any bytes.
 */
export function StorageMap({ repositories, note, className }: StorageMapProps) {
  const layout = useMemo(() => layoutStorageMap(repositories), [repositories])
  if (layout.columns.length === 0) return null
  return (
    <div className={className}>
      <div
        role="img"
        aria-label={mapLabel(layout.columns)}
        className="flex h-[9.375rem] gap-0.5 sm:h-[12.25rem]"
      >
        {layout.columns.map((column) => (
          <Column key={column.format} column={column} />
        ))}
      </div>
      <Legend columns={layout.columns} />
      {note ? <p className="mt-2 text-sm text-muted-foreground">{note}</p> : null}
    </div>
  )
}
