/**
 * Layout of the storage map: one column per format, as wide as the format's share of all bytes,
 * and inside a column every repository as a rectangle whose area is its share of the column (a
 * squarified treemap: biggest first, rows built along the shorter side, rectangles kept close
 * to squares). Pure arithmetic: no DOM, no pixels. The component turns the shares into flex
 * factors and the rectangles into percentages.
 *
 * A repository that holds nothing (or came without statistics) has no area, so it is not on
 * the map; the list under the map still shows it.
 */

/** What the layout needs to know about a repository. */
export interface MapEntry {
  name: string
  format: string
  /** Bytes the repository holds; null or undefined when the server sent no statistics. */
  sizeBytes: number | null | undefined
}

/** A rectangle in fractions (0 to 1) of its column: x and w of its width, y and h of its height. */
export interface MapRect {
  x: number
  y: number
  w: number
  h: number
}

export interface MapBlock<T extends MapEntry> {
  entry: T
  sizeBytes: number
  rect: MapRect
  /** A hint: true when the block is large enough to carry the name and the size. */
  showLabel: boolean
}

export interface MapColumn<T extends MapEntry> {
  format: string
  sizeBytes: number
  /** Share of all bytes on the map, above 0 and at most 1. */
  share: number
  /** Every repository of the format that holds bytes, biggest first. */
  blocks: readonly MapBlock<T>[]
}

export interface StorageMapLayout<T extends MapEntry> {
  totalBytes: number
  columns: readonly MapColumn<T>[]
}

export interface StorageMapOptions {
  /** Width of the whole map divided by its height. */
  aspect?: number
}

/** The map on a wide screen: 1120 by 196 CSS pixels. */
export const DEFAULT_MAP_ASPECT = 5.7
/** A block narrower than this share of the whole map's width cannot hold a name. */
export const LABEL_MIN_MAP_WIDTH = 0.09
/** A block lower than this share of the map's height cannot hold a name and a size. */
export const LABEL_MIN_MAP_HEIGHT = 0.22

interface Sized<T extends MapEntry> {
  entry: T
  sizeBytes: number
}

function sized<T extends MapEntry>(entries: readonly T[]): Sized<T>[] {
  return entries.flatMap((entry) => {
    const size = entry.sizeBytes
    return typeof size === 'number' && Number.isFinite(size) && size > 0
      ? [{ entry, sizeBytes: size }]
      : []
  })
}

/** The sized repositories of each format, formats in the order they first appear. */
function byFormat<T extends MapEntry>(items: readonly Sized<T>[]): [string, Sized<T>[]][] {
  const formats = [...new Set(items.map((item) => item.entry.format))]
  return formats.map((format) => [format, items.filter((item) => item.entry.format === format)])
}

function sum(values: readonly number[]): number {
  return values.reduce((total, value) => total + value, 0)
}

const bytes = (items: readonly { sizeBytes: number }[]): number =>
  sum(items.map((item) => item.sizeBytes))

const clamp = (value: number, min: number, max: number): number =>
  Math.min(Math.max(value, min), max)

/** Biggest first; equal sizes by name, so the picture does not depend on the input order. */
function bySizeThenName<T extends MapEntry>(a: Sized<T>, b: Sized<T>): number {
  return b.sizeBytes - a.sizeBytes || a.entry.name.localeCompare(b.entry.name)
}

/**
 * How far from a square the worst rectangle of a row is (1 is a square). The row holds `total`
 * of area and lies along a side of the given length; its extremes are the biggest and the
 * smallest area in it.
 */
function worstRatio(biggest: number, smallest: number, total: number, side: number): number {
  const side2 = side * side
  const total2 = total * total
  return Math.max((side2 * biggest) / total2, total2 / (side2 * smallest))
}

/**
 * How many of the areas (biggest first) make the next row along a side of the given length.
 * The row takes areas for as long as its worst rectangle does not get further from a square.
 */
function rowLength(areas: readonly number[], side: number): number {
  const biggest = areas[0] ?? 0
  let total = 0
  let worst = Number.POSITIVE_INFINITY
  let count = 0
  for (const area of areas) {
    const next = worstRatio(biggest, area, total + area, side)
    if (count > 0 && next > worst) break
    total += area
    worst = next
    count += 1
  }
  return count
}

interface PlacedRow {
  rects: MapRect[]
  /** What is left of the free rectangle after the row. */
  free: MapRect
}

/**
 * Puts a row into the free rectangle along its shorter side: down the left edge when the
 * rectangle is wide, across the top edge when it is tall.
 */
function placeRow(areas: readonly number[], free: MapRect): PlacedRow {
  const down = free.w >= free.h
  const side = down ? free.h : free.w
  const thickness = side > 0 ? sum(areas) / side : 0
  const lengths = areas.map((area) => (thickness > 0 ? area / thickness : 0))
  const rects = lengths.map((length, index): MapRect => {
    const offset = sum(lengths.slice(0, index))
    return down
      ? { x: free.x, y: free.y + offset, w: thickness, h: length }
      : { x: free.x + offset, y: free.y, w: length, h: thickness }
  })
  return {
    rects,
    free: down
      ? { ...free, x: free.x + thickness, w: free.w - thickness }
      : { ...free, y: free.y + thickness, h: free.h - thickness },
  }
}

/**
 * A squarified treemap of the sizes (biggest first) in a box `width` wide and 1 high, so that
 * a square on the screen is a square here. Returns one rectangle per size, in fractions of the
 * box. Rounding of very uneven sizes must not push a rectangle out of the box, so every
 * rectangle is cut to it.
 */
function squarify(sizes: readonly number[], width: number): MapRect[] {
  const total = sum(sizes)
  const areas = sizes.map((size) => (size / total) * width)
  let free: MapRect = { x: 0, y: 0, w: width, h: 1 }
  let placed: readonly MapRect[] = []
  while (placed.length < areas.length) {
    const rest = areas.slice(placed.length)
    const row = placeRow(rest.slice(0, rowLength(rest, Math.min(free.w, free.h))), free)
    placed = [...placed, ...row.rects]
    free = row.free
  }
  return placed.map((rect) => {
    const x = clamp(rect.x / width, 0, 1)
    const y = clamp(rect.y, 0, 1)
    return { x, y, w: clamp(rect.w / width, 0, 1 - x), h: clamp(rect.h, 0, 1 - y) }
  })
}

function columnBlocks<T extends MapEntry>(
  items: readonly Sized<T>[],
  share: number,
  aspect: number,
): MapBlock<T>[] {
  const ordered = [...items].sort(bySizeThenName)
  const sizes = ordered.map((item) => item.sizeBytes)
  const rects = squarify(sizes, aspect * share)
  return ordered.flatMap((item, index) => {
    const rect = rects[index]
    if (rect === undefined) return []
    const showLabel = rect.w * share >= LABEL_MIN_MAP_WIDTH && rect.h >= LABEL_MIN_MAP_HEIGHT
    return [{ entry: item.entry, sizeBytes: item.sizeBytes, rect, showLabel }]
  })
}

/**
 * Columns ordered by their bytes (equal ones by format name), blocks ordered by size, both
 * biggest first. Every repository that holds bytes gets a block. The input is not changed.
 */
export function layoutStorageMap<T extends MapEntry>(
  entries: readonly T[],
  options: StorageMapOptions = {},
): StorageMapLayout<T> {
  const wanted = options.aspect ?? DEFAULT_MAP_ASPECT
  const aspect = Number.isFinite(wanted) && wanted > 0 ? wanted : DEFAULT_MAP_ASPECT
  const items = sized(entries)
  const totalBytes = bytes(items)
  if (totalBytes <= 0) return { totalBytes: 0, columns: [] }

  const columns = byFormat(items)
    .map(([format, group]): MapColumn<T> => {
      const sizeBytes = bytes(group)
      const share = sizeBytes / totalBytes
      return { format, sizeBytes, share, blocks: columnBlocks(group, share, aspect) }
    })
    .sort((a, b) => b.sizeBytes - a.sizeBytes || a.format.localeCompare(b.format))
  return { totalBytes, columns }
}
