import { QueryClient } from '@tanstack/react-query'
import { beforeEach, describe, expect, it } from 'vitest'
import { ROLE_ID, type UserRecord } from '@/features/roles/mock-seed'
import { commit, identity } from '@/features/roles/mock-store'
import { useIdentityMock } from '@/features/roles/test-support'
import { nth } from '@/test/api-json'
import { localAdminsQuery, userPage } from './api'

beforeEach(() => {
  useIdentityMock()
})

/** A local account like the seeded administrator, with its own id, name and roles. */
function account(n: number, username: string, roles: Partial<UserRecord>): UserRecord {
  return {
    ...nth(identity().users, 0),
    id: `0192f6c4-5a1e-7000-8000-0000000b${n.toString(16).padStart(4, '0')}`,
    username,
    manualRoleIds: [],
    external: [],
    ...roles,
  }
}

/** An enabled local account that holds `nx-admin` only because a group mapping grants it. */
const mapped = (n: number, username: string): UserRecord =>
  account(n, username, {
    external: [{ roleId: ROLE_ID.admin, origin: 'ldap', groups: ['cn=admins'] }],
  })

const admins = async (): Promise<string[]> =>
  (await new QueryClient().fetchQuery(localAdminsQuery)).map((u) => u.username)

describe('localAdminsQuery', () => {
  it('finds the seeded administrator', async () => {
    expect(await admins()).toEqual(['admin'])
  })

  it('must_not_count_an_account_that_holds_nx_admin_through_a_group', async () => {
    commit({ users: [...identity().users, mapped(1, 'aaa-mapped')] })
    // The list filter `role` answers both accounts; the guard of the node counts one.
    expect(await admins()).toEqual(['admin'])
  })

  it('must_find_a_second_administrator_behind_many_accounts_a_group_made_one', async () => {
    const crowd = Array.from({ length: 120 }, (_, n) =>
      mapped(n + 10, `aaa-${String(n).padStart(3, '0')}`),
    )
    const second = account(2, 'zed', { manualRoleIds: [ROLE_ID.admin] })
    commit({ users: [...identity().users, ...crowd, second] })
    expect(await admins()).toEqual(['admin', 'zed'])
  })

  it('must_not_count_a_disabled_or_an_external_account', async () => {
    const disabled = account(3, 'off', { manualRoleIds: [ROLE_ID.admin], enabled: false })
    const external = account(4, 'ext', { manualRoleIds: [ROLE_ID.admin], source: 'ldap' })
    commit({ users: [...identity().users, disabled, external] })
    expect(await admins()).toEqual(['admin'])
  })
})

describe('userPage', () => {
  it('must_not_send_an_empty_q_which_the_node_refuses', async () => {
    const page = await userPage({ q: '' }, undefined, 5).fetchPage({
      after: null,
      signal: new AbortController().signal,
    })
    expect(page.items).toHaveLength(5)
  })
})
