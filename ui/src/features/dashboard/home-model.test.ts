import { describe, expect, it } from 'vitest'
import {
  formatOverview,
  formatShare,
  quotaPercent,
  setupProgress,
  storesNote,
  storesUsedBytes,
  typeCounts,
} from './home-model'
import { repositoryOf } from './summary-fixture'

const MIB = 1024 ** 2

describe('formatOverview', () => {
  it('orders by size and shares out the stored bytes when the sizes are known', () => {
    const items = [
      repositoryOf('npm', 100),
      repositoryOf('raw', 200),
      repositoryOf('raw', 100),
      repositoryOf('npm', 0),
      repositoryOf('npm', null),
    ]
    const overview = formatOverview({ npm: 3, raw: 2 }, { items, complete: true })
    expect(overview).toEqual({
      basis: 'size',
      rows: [
        { format: 'raw', count: 2, sizeBytes: 300 * MIB, share: 0.75 },
        { format: 'npm', count: 3, sizeBytes: 100 * MIB, share: 0.25 },
      ],
      count: 5,
      totalBytes: 400 * MIB,
      withoutSize: 1,
      complete: true,
    })
  })

  it('shares out the repositories, most first, while there are no sizes', () => {
    const overview = formatOverview({ raw: 1, npm: 3 }, undefined)
    expect(overview.basis).toBe('count')
    expect(overview.rows).toEqual([
      { format: 'npm', count: 3, sizeBytes: null, share: 0.75 },
      { format: 'raw', count: 1, sizeBytes: null, share: 0.25 },
    ])
  })

  it.each([
    ['the list is empty', []],
    ['no size is shown to the caller', [repositoryOf('npm', null)]],
    ['nothing is stored yet', [repositoryOf('npm', 0)]],
  ])('falls back to the counts when %s', (_, items) => {
    const overview = formatOverview({ npm: 1 }, { items, complete: true })
    expect(overview.basis).toBe('count')
    expect(overview.rows).toEqual([{ format: 'npm', count: 1, sizeBytes: null, share: 1 }])
  })

  it('must_not_call_an_unseen_size_zero', () => {
    const items = [repositoryOf('npm', 10), repositoryOf('raw', null)]
    const { rows } = formatOverview({ npm: 1, raw: 1, pypi: 1 }, { items, complete: false })
    expect(rows.map((row) => [row.format, row.sizeBytes])).toEqual([
      ['npm', 10 * MIB],
      ['pypi', null],
      ['raw', null],
    ])
  })

  it('must_not_count_the_bytes_of_a_format_the_summary_does_not_list', () => {
    const items = [repositoryOf('npm', 10), repositoryOf('raw', 30)]
    const overview = formatOverview({ npm: 1 }, { items, complete: true })
    expect(overview.totalBytes).toBe(10 * MIB)
    expect(overview.rows.map((row) => row.share)).toEqual([1])
  })

  it('has no rows for no repositories', () => {
    expect(formatOverview({}, undefined)).toMatchObject({ rows: [], count: 0 })
  })
})

describe('formatShare', () => {
  it.each([
    [1, '100%'],
    [0.161, '16.1%'],
    [0.14, '14.0%'],
    [0.0001, '<0.1%'],
    [0.99995, '>99.9%'],
    [0.999, '99.9%'],
    [0, '0.0%'],
  ])('writes %d as %s', (share, text) => {
    expect(formatShare(share)).toBe(text)
  })
})

describe('typeCounts', () => {
  const texts = (byType: Record<string, number>) => typeCounts(byType).map((entry) => entry.text)

  it('names the types in a fixed order and leaves out the empty ones', () => {
    expect(texts({ group: 7, proxy: 7, hosted: 114 })).toEqual(['114 hosted', '7 proxy', '7 group'])
    expect(texts({ proxy: 2, hosted: 0 })).toEqual(['2 proxy'])
  })

  it('shows a type added later as it is sent, with its own filter value', () => {
    expect(typeCounts({ mirror: 1, hosted: 2 })).toEqual([
      { type: 'hosted', text: '2 hosted' },
      { type: 'mirror', text: '1 mirror' },
    ])
  })
})

describe('storesUsedBytes', () => {
  it('adds up what the stores hold, and is zero without stores', () => {
    expect(storesUsedBytes([{ used_bytes: 5 }, { used_bytes: 7 }])).toBe(12)
    expect(storesUsedBytes([])).toBe(0)
  })
})

describe('storesNote', () => {
  const stores = (...health: ('ok' | 'degraded' | 'unreachable' | 'unknown')[]) =>
    health.map((state) => ({ health: state }))

  it('is null when every store is healthy', () => {
    expect(storesNote(stores('ok', 'ok'))).toBeNull()
  })

  it('counts every state that is not healthy and takes the mark of the worst', () => {
    expect(storesNote(stores('ok', 'degraded'))).toEqual({ status: 'warning', label: '1 degraded' })
    expect(storesNote(stores('unknown'))).toEqual({ status: 'unknown', label: '1 unknown' })
    expect(storesNote(stores('degraded', 'unreachable', 'degraded'))).toEqual({
      status: 'error',
      label: '1 unreachable, 2 degraded',
    })
  })
})

describe('quotaPercent', () => {
  it('is the rounded share of the quota, or null without one', () => {
    expect(quotaPercent({ used_bytes: 384, quota_bytes: 1000 })).toBe(38)
    expect(quotaPercent({ used_bytes: 384, quota_bytes: null })).toBeNull()
    expect(quotaPercent({ used_bytes: 384, quota_bytes: 0 })).toBeNull()
  })
})

describe('setupProgress', () => {
  it('puts the open steps first and does not change the input', () => {
    const steps = [
      { id: 'create_blob_store', done: true, link: '/a' },
      { id: 'create_token', done: false, link: '/b' },
      { id: 'set_base_url', done: true, link: '/c' },
    ] as const
    const progress = setupProgress(steps)
    expect(progress.steps.map((step) => step.id)).toEqual([
      'create_token',
      'create_blob_store',
      'set_base_url',
    ])
    expect(progress.done).toBe(2)
    expect(steps[0].id).toBe('create_blob_store')
  })
})
