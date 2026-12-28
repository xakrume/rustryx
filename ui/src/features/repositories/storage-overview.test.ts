import { describe, expect, it } from 'vitest'
import { buildRepositories } from '@/mocks/data'
import type { RepositoryView } from './api'
import { storageTotals } from './storage-overview'

function sized(repo: RepositoryView, sizeBytes: number | null): RepositoryView {
  const stats = { component_count: 1, asset_count: 1, size_bytes: sizeBytes ?? 0, as_of: '' }
  return { ...repo, stats: sizeBytes === null ? null : stats }
}

describe('storageTotals', () => {
  it('is all zero for no repositories', () => {
    expect(storageTotals([])).toEqual({ count: 0, totalBytes: 0, withoutSize: 0, offline: 0 })
  })

  it('counts every repository, sums the known sizes, counts the others and the offline', () => {
    const [first, second, third] = buildRepositories()
    if (!first || !second || !third) throw new Error('the seed holds at least three repositories')
    const totals = storageTotals([
      sized({ ...first, online: true }, 10),
      sized({ ...second, online: false }, null),
      sized({ ...third, online: false }, 5),
    ])
    expect(totals).toEqual({ count: 3, totalBytes: 15, withoutSize: 1, offline: 2 })
  })

  it('agrees with the seed of the mock: 128 repositories, every 17th offline', () => {
    const totals = storageTotals(buildRepositories())
    expect(totals.count).toBe(128)
    expect(totals.offline).toBe(7)
    expect(totals.withoutSize).toBe(0)
    expect(totals.totalBytes).toBeGreaterThan(0)
  })
})
