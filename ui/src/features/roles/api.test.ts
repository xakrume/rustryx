import { beforeEach, describe, expect, it } from 'vitest'
import { privilegePage } from '@/features/privileges/api'
import { rolePage } from './api'
import { useIdentityMock } from './test-support'

beforeEach(() => {
  useIdentityMock()
})

const first = { after: null, signal: new AbortController().signal }

/** The node answers 400 `invalid_query` to an empty filter, and so does the mock. */
describe('list queries of roles and privileges', () => {
  it('must_not_send_an_empty_q_for_roles', async () => {
    const page = await rolePage({ q: '' }, 100).fetchPage(first)
    expect(page.items.length).toBeGreaterThan(3)
  })

  it('must_not_send_an_empty_q_or_repository_for_privileges', async () => {
    const page = await privilegePage({ q: '', repository: '' }, 100).fetchPage(first)
    expect(page.items.length).toBeGreaterThan(10)
  })
})
