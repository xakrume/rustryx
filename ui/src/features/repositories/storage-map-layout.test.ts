import { describe, expect, it } from 'vitest'
import {
  DEFAULT_MAP_ASPECT,
  LABEL_MIN_MAP_HEIGHT,
  LABEL_MIN_MAP_WIDTH,
  layoutStorageMap,
  type MapColumn,
  type MapEntry,
  type MapRect,
} from './storage-map-layout'

const GIB = 1024 ** 3
/** Room for the rounding of floating point sums. */
const EPSILON = 1e-9

function entry(name: string, format: string, gib: number | null): MapEntry {
  return { name, format, sizeBytes: gib === null ? null : gib * GIB }
}

/** Repositories of one format with these sizes in GiB, named after their place in the list. */
function entries(format: string, sizes: readonly number[]): MapEntry[] {
  return sizes.map((gib, index) => entry(`${format}-${index + 1}`, format, gib))
}

/** Names of the blocks of a column in drawing order. */
function names(column: MapColumn<MapEntry> | undefined): string[] {
  return (column?.blocks ?? []).map((block) => block.entry.name)
}

function rects(column: MapColumn<MapEntry> | undefined): MapRect[] {
  return (column?.blocks ?? []).map((block) => block.rect)
}

const area = (rect: MapRect): number => rect.w * rect.h

function expectRect(actual: MapRect | undefined, expected: MapRect) {
  if (actual === undefined) throw new Error('the block is missing')
  expect(actual.x).toBeCloseTo(expected.x)
  expect(actual.y).toBeCloseTo(expected.y)
  expect(actual.w).toBeCloseTo(expected.w)
  expect(actual.h).toBeCloseTo(expected.h)
}

/** How much two rectangles cover each other: the area they share. */
function overlap(a: MapRect, b: MapRect): number {
  const width = Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x)
  const height = Math.min(a.y + a.h, b.y + b.h) - Math.max(a.y, b.y)
  return width > EPSILON && height > EPSILON ? width * height : 0
}

/** Everything a column of the map must hold true, whatever its sizes are. */
function expectTiled(column: MapColumn<MapEntry> | undefined) {
  if (column === undefined) throw new Error('the column is missing')
  const all = rects(column)
  for (const block of column.blocks) {
    const { rect } = block
    expect(rect.x).toBeGreaterThanOrEqual(0)
    expect(rect.y).toBeGreaterThanOrEqual(0)
    expect(rect.x + rect.w).toBeLessThanOrEqual(1 + EPSILON)
    expect(rect.y + rect.h).toBeLessThanOrEqual(1 + EPSILON)
    expect(area(rect)).toBeCloseTo(block.sizeBytes / column.sizeBytes, 6)
  }
  expect(all.reduce((total, rect) => total + area(rect), 0)).toBeCloseTo(1, 6)
  const covered = all.reduce(
    (total, a, index) => all.slice(index + 1).reduce((sum, b) => sum + overlap(a, b), total),
    0,
  )
  expect(covered).toBe(0)
}

/** Sizes that differ a little, like the repositories of one format on a busy server. */
const SIMILAR = [39, 37, 36, 34, 33, 31, 30, 28, 27, 25, 24, 22, 21, 19, 18, 16, 15, 13]

describe('layoutStorageMap', () => {
  it('returns no columns and a zero total for no repositories', () => {
    expect(layoutStorageMap([])).toEqual({ totalBytes: 0, columns: [] })
  })

  it('orders columns by their total and blocks by their size, biggest first', () => {
    const layout = layoutStorageMap([
      entry('npm-proxy', 'npm', 10),
      entry('docker-proxy', 'docker', 20),
      entry('docker-releases', 'docker', 30),
      entry('npm-releases', 'npm', 14),
      entry('helm-releases', 'helm', 26),
    ])
    expect(layout.totalBytes).toBe(100 * GIB)
    expect(layout.columns.map((c) => c.format)).toEqual(['docker', 'helm', 'npm'])
    expect(layout.columns.map((c) => c.sizeBytes / GIB)).toEqual([50, 26, 24])
    expect(layout.columns.map((c) => c.share)).toEqual([0.5, 0.26, 0.24])
    expect(names(layout.columns[0])).toEqual(['docker-releases', 'docker-proxy'])
    expect(names(layout.columns[2])).toEqual(['npm-releases', 'npm-proxy'])
  })

  it('breaks ties by name so the picture never depends on the input order', () => {
    const forward = layoutStorageMap([entry('b', 'npm', 5), entry('a', 'npm', 5)])
    const backward = layoutStorageMap([entry('a', 'npm', 5), entry('b', 'npm', 5)])
    expect(forward).toEqual(backward)
    expect(names(forward.columns[0])).toEqual(['a', 'b'])
    const columns = layoutStorageMap([entry('x', 'npm', 5), entry('y', 'helm', 5)]).columns
    expect(columns.map((c) => c.format)).toEqual(['helm', 'npm'])
  })

  it('gives every repository that holds bytes one block, however many there are', () => {
    const column = layoutStorageMap(entries('npm', SIMILAR)).columns[0]
    expect(names(column)).toEqual(SIMILAR.map((_, index) => `npm-${index + 1}`))
    expect(new Set(names(column)).size).toBe(SIMILAR.length)
    expect(column?.blocks.map((block) => block.sizeBytes / GIB)).toEqual(SIMILAR)
  })

  it('tiles a column: areas follow the sizes, nothing overlaps or leaves the column', () => {
    expectTiled(layoutStorageMap(entries('npm', SIMILAR)).columns[0])
    const crumbs = Array.from({ length: 30 }, () => 1)
    expectTiled(layoutStorageMap(entries('npm', [400, ...crumbs])).columns[0])
    expectTiled(layoutStorageMap(entries('npm', [6, 6, 4, 3, 2, 2, 1])).columns[0])
    const mixed = layoutStorageMap([
      ...entries('docker', SIMILAR),
      ...entries('helm', [50, 20, 5, 1]),
      ...entries('raw', [0.25]),
    ])
    expect(mixed.columns).toHaveLength(3)
    for (const column of mixed.columns) expectTiled(column)
  })

  it('keeps blocks close to squares on the screen', () => {
    // One of seven formats of equal weight: a column about 160 by 196 pixels.
    const aspect = DEFAULT_MAP_ASPECT / 7
    const column = layoutStorageMap(entries('npm', SIMILAR), { aspect }).columns[0]
    const stretch = rects(column).map((rect) => {
      const ratio = (rect.w * aspect) / rect.h
      return Math.max(ratio, 1 / ratio)
    })
    expect(Math.max(...stretch)).toBeLessThan(2)
  })

  it('follows the classic squarified example', () => {
    // Areas 6, 6, 4, 3, 2, 2, 1 in a box 6 wide and 4 high.
    const sizes = [6, 6, 4, 3, 2, 2, 1]
    const column = layoutStorageMap(entries('npm', sizes), { aspect: 6 / 4 }).columns[0]
    const [first, second, third, fourth, ...lastRow] = rects(column)
    // The two biggest are stacked down the left half.
    expectRect(first, { x: 0, y: 0, w: 0.5, h: 0.5 })
    expectRect(second, { x: 0, y: 0.5, w: 0.5, h: 0.5 })
    // The next two sit side by side across the top of what is left.
    expectRect(third, { x: 0.5, y: 0, w: 2 / 7, h: 7 / 12 })
    expectRect(fourth, { x: 0.5 + 2 / 7, y: 0, w: 3 / 14, h: 7 / 12 })
    // The last three share the row under them.
    expect(lastRow).toHaveLength(3)
    for (const rect of lastRow) {
      expect(rect.y).toBeCloseTo(7 / 12)
      expect(rect.h).toBeCloseTo(5 / 12)
    }
  })

  it('lays blocks along the shorter side of the column, in screen proportions', () => {
    const pair = [entry('a', 'npm', 5), entry('b', 'npm', 5)]
    // A column twice as wide as high: two squares side by side.
    const [left, right] = rects(layoutStorageMap(pair, { aspect: 2 }).columns[0])
    expectRect(left, { x: 0, y: 0, w: 0.5, h: 1 })
    expectRect(right, { x: 0.5, y: 0, w: 0.5, h: 1 })
    // A column twice as high as wide: the same squares, one above the other.
    const [upper, lower] = rects(layoutStorageMap(pair, { aspect: 0.5 }).columns[0])
    expectRect(upper, { x: 0, y: 0, w: 1, h: 0.5 })
    expectRect(lower, { x: 0, y: 0.5, w: 1, h: 0.5 })
  })

  it('uses the share of the column in the whole map as its width', () => {
    // Two formats of equal weight on a map 4 by 1: each column is 2 by 1.
    const repositories = [...entries('npm', [5, 5]), ...entries('helm', [5, 5])]
    const layout = layoutStorageMap(repositories, { aspect: 4 })
    expect(layout.columns.map((c) => c.share)).toEqual([0.5, 0.5])
    for (const column of layout.columns) {
      const [left, right] = rects(column)
      expectRect(left, { x: 0, y: 0, w: 0.5, h: 1 })
      expectRect(right, { x: 0.5, y: 0, w: 0.5, h: 1 })
    }
  })

  it('falls back to the default proportions for an aspect that is not a positive number', () => {
    const repositories = entries('npm', SIMILAR)
    const expected = layoutStorageMap(repositories, { aspect: DEFAULT_MAP_ASPECT })
    expect(layoutStorageMap(repositories)).toEqual(expected)
    expect(layoutStorageMap(repositories, { aspect: 0 })).toEqual(expected)
    expect(layoutStorageMap(repositories, { aspect: -3 })).toEqual(expected)
    expect(layoutStorageMap(repositories, { aspect: Number.NaN })).toEqual(expected)
  })

  it('labels a block only when it is wide and tall enough on the whole map', () => {
    const layout = layoutStorageMap([
      entry('big', 'docker', 60),
      entry('thin', 'docker', 10),
      entry('narrow', 'helm', 5),
      entry('other', 'npm', 25),
    ])
    const labelled = layout.columns
      .flatMap((column) => column.blocks)
      .filter((block) => block.showLabel)
      .map((block) => block.entry.name)
    // docker is 70% of the map: "big" takes 6/7 of its width and "thin" the last 1/7, which is
    // 10% of the map. helm is 5% of the map: too narrow, however tall its only block is.
    expect(labelled).toEqual(['big', 'thin', 'other'])
    expect(0.05).toBeLessThan(LABEL_MIN_MAP_WIDTH)
  })

  it('labels no block that is too low, however wide it is', () => {
    // A map twice as high as wide: the small repository is a strip across its bottom.
    const pair = [entry('big', 'npm', 9), entry('low', 'npm', 1)]
    const [big, low] = layoutStorageMap(pair, { aspect: 0.5 }).columns[0]?.blocks ?? []
    expectRect(low?.rect, { x: 0, y: 0.9, w: 1, h: 0.1 })
    expect(low?.rect.h).toBeLessThan(LABEL_MIN_MAP_HEIGHT)
    expect(low?.showLabel).toBe(false)
    expect(big?.showLabel).toBe(true)
  })

  it('labels nothing in a crowd of similar repositories', () => {
    const formats = ['docker', 'helm', 'maven2', 'npm', 'pypi', 'pub', 'raw']
    const layout = layoutStorageMap(formats.flatMap((format) => entries(format, SIMILAR)))
    const blocks = layout.columns.flatMap((column) => column.blocks)
    expect(blocks).toHaveLength(formats.length * SIMILAR.length)
    expect(blocks.filter((block) => block.showLabel)).toEqual([])
  })

  it('leaves out repositories that hold nothing or have no statistics', () => {
    const layout = layoutStorageMap([
      entry('full', 'raw', 4),
      entry('empty', 'raw', 0),
      entry('unknown', 'raw', null),
      { name: 'missing', format: 'pub', sizeBytes: undefined },
      { name: 'broken', format: 'pub', sizeBytes: Number.NaN },
      { name: 'endless', format: 'pub', sizeBytes: Number.POSITIVE_INFINITY },
      { name: 'negative', format: 'pub', sizeBytes: -5 },
    ])
    expect(layout.totalBytes).toBe(4 * GIB)
    expect(layout.columns.map((c) => c.format)).toEqual(['raw'])
    expect(names(layout.columns[0])).toEqual(['full'])
  })

  it('returns no columns when every repository is empty, without dividing by zero', () => {
    const layout = layoutStorageMap([entry('a', 'npm', 0), entry('b', 'docker', 0)])
    expect(layout).toEqual({ totalBytes: 0, columns: [] })
  })

  it('draws a single repository as one block that fills its column', () => {
    const only = entry('only', 'maven2', 3)
    const layout = layoutStorageMap([only])
    expect(layout.columns).toEqual([
      {
        format: 'maven2',
        sizeBytes: 3 * GIB,
        share: 1,
        blocks: [
          { entry: only, sizeBytes: 3 * GIB, rect: { x: 0, y: 0, w: 1, h: 1 }, showLabel: true },
        ],
      },
    ])
  })

  it('keeps a tiny repository next to a huge one inside the column', () => {
    const layout = layoutStorageMap([
      { name: 'huge', format: 'docker', sizeBytes: 40 * GIB },
      { name: 'tiny', format: 'docker', sizeBytes: 1 },
    ])
    const column = layout.columns[0]
    expect(names(column)).toEqual(['huge', 'tiny'])
    for (const rect of rects(column)) {
      const values = [rect.x, rect.y, rect.w, rect.h]
      expect(values.every((value) => Number.isFinite(value) && value >= 0)).toBe(true)
      expect(rect.x + rect.w).toBeLessThanOrEqual(1 + EPSILON)
      expect(rect.y + rect.h).toBeLessThanOrEqual(1 + EPSILON)
    }
  })

  it('lays out a thousand repositories', () => {
    const sizes = Array.from({ length: 1000 }, (_, index) => 1 + ((index * 37) % 101))
    const column = layoutStorageMap(entries('raw', sizes)).columns[0]
    expect(column?.blocks).toHaveLength(1000)
    expectTiled(column)
  })

  it('does not change its input', () => {
    const repositories = [
      entry('small', 'npm', 1),
      entry('large', 'npm', 9),
      entry('other', 'docker', 4),
    ]
    const before = repositories.map((repository) => ({ ...repository }))
    const frozen = Object.freeze(repositories.map((repository) => Object.freeze(repository)))
    const layout = layoutStorageMap(frozen)
    expect(repositories).toEqual(before)
    expect(names(layout.columns[0])).toEqual(['large', 'small'])
    expect(layout.columns[0]?.blocks[0]?.entry).toBe(repositories[1])
  })
})
