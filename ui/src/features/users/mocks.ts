import { http, type HttpHandler } from 'msw'
import {
  checkOptionalIfMatch,
  handle,
  jsonWithEtag,
  MockProblem,
  noContent,
  pageResponse,
  readJson,
  requireIfMatch,
  slice,
  startsWithText,
  type Caller,
} from '@/features/roles/mock-http'
import { ROLE_ID, type UserRecord } from '@/features/roles/mock-seed'
import {
  audit,
  commit,
  etagOfUser,
  findUser,
  freshId,
  identity,
  isLastAdministrator,
  isoNow,
  userView,
} from '@/features/roles/mock-store'
import {
  assignable,
  isUuid,
  parseNewAccount,
  parseNewPassword,
  parseProfilePatch,
  parseRoleIds,
} from './mock-input'

const SORTS = ['username', '-username', 'created_at', '-created_at']
const SOURCES = ['local', 'ldap', 'oidc']

const replaceUser = (next: UserRecord): void =>
  commit({ users: identity().users.map((u) => (u.id === next.id ? next : u)) })

const roleNames = (ids: readonly string[]): string[] =>
  identity()
    .roles.filter((r) => ids.includes(r.id))
    .map((r) => r.name)
    .sort()

/** The names of the roles of an account, whatever the origin of the row. */
const roleNamesOf = (user: UserRecord): string[] =>
  roleNames([...user.manualRoleIds, ...user.external.map((e) => e.roleId)])

/** The account of a path. An id that is no UUID is a malformed path, not a missing user. */
function userAt(params: { userId?: unknown }): UserRecord {
  const id = String(params.userId)
  if (!isUuid(id)) throw new MockProblem(400, 'invalid_path', 'The path has an invalid value')
  return findUser(id)
}

const isSelf = (caller: Caller, user: UserRecord): boolean => caller.username === user.username

const selfRefusal = (message: string): MockProblem =>
  new MockProblem(409, 'cannot_modify_self', message)

const lastAdmin = (): MockProblem =>
  new MockProblem(409, 'last_admin', 'This is the last local administrator')

const byName = (a: UserRecord, b: UserRecord): number => {
  const [x, y] = [a.username.toLowerCase(), b.username.toLowerCase()]
  return x < y ? -1 : x > y ? 1 : 0
}

const byCreation = (a: UserRecord, b: UserRecord): number =>
  a.created_at.localeCompare(b.created_at) || a.id.localeCompare(b.id)

/** `q`, `source`, `enabled`, `role` and `sort` of the list, refused the way the node does. */
function listed(url: URL): UserRecord[] {
  const text = (name: string): string | null => url.searchParams.get(name) || null
  const [q, source, role] = [url.searchParams.get('q'), text('source'), text('role')]
  const enabled = url.searchParams.get('enabled')
  const sort = url.searchParams.get('sort') ?? 'username'
  if (!SORTS.includes(sort)) {
    throw new MockProblem(400, 'unsupported_sort', 'The endpoint cannot sort by this field')
  }
  const refused = (message: string) => new MockProblem(400, 'invalid_query', message)
  if (source !== null && !SOURCES.includes(source)) throw refused('source is not a known source')
  if (enabled !== null && enabled !== 'true' && enabled !== 'false') {
    throw refused('enabled must be true or false')
  }
  // The contract bounds `q` from below too; an empty `role` filters nothing, as on the node.
  if (q === '') throw refused('q must have 1 to 128 characters')
  if ([q, role].some((value) => value !== null && [...value].length > 128)) {
    throw refused('A filter is too long')
  }
  const users = identity()
    .users.filter(
      (u) =>
        q === null ||
        startsWithText(u.username, q) ||
        startsWithText(u.email, q) ||
        startsWithText(u.display_name, q),
    )
    .filter((u) => source === null || u.source === source)
    .filter((u) => enabled === null || u.enabled === (enabled === 'true'))
    .filter((u) => role === null || roleNamesOf(u).includes(role))
    .sort(sort.endsWith('created_at') ? byCreation : byName)
  return sort.startsWith('-') ? users.reverse() : users
}

/**
 * Stateful mock of the users API. It answers the way the node does
 * (crates/rustryx-server/src/wiring/catalog/users.rs), in the same order of refusals: the
 * account (404), the version (428, 412), the body (400), the identity provider's fields (409
 * `external_identity`), the account in use (409 `cannot_modify_self`), the last administrator
 * (409 `last_admin`). A write that changes nothing writes nothing and leaves no audit record.
 */
export const handlers: HttpHandler[] = [
  http.get('/api/v1/users', ({ request }) =>
    handle(request, { feature: 'users' }, () => {
      const url = new URL(request.url)
      return pageResponse(slice(listed(url).map(userView), url))
    }),
  ),

  http.post('/api/v1/users', ({ request }) =>
    handle(request, { feature: 'users' }, async (caller) => {
      const input = parseNewAccount(await readJson<unknown>(request))
      assignable(input.roleIds, 'local')
      const clash = identity().users.find(
        (u) => u.username.toLowerCase() === input.username.toLowerCase(),
      )
      if (clash) {
        throw new MockProblem(
          409,
          clash.source === 'local' ? 'already_exists' : 'username_conflict',
          clash.source === 'local'
            ? 'A user with this name exists'
            : 'The username is used by an account from another source',
        )
      }
      const user: UserRecord = {
        id: freshId(),
        username: input.username,
        source: 'local',
        issuer: null,
        subject: null,
        email: input.email,
        display_name: input.displayName,
        enabled: true,
        created_at: isoNow(),
        last_login_at: null,
        manualRoleIds: input.roleIds,
        external: [],
        groupsSeen: null,
        tokensValidAfter: null,
        password: input.password,
      }
      commit({ users: [...identity().users, user] })
      audit(caller, {
        kind: 'rbac_change',
        action: 'user.create',
        target: user.username,
        detail: { id: user.id, source: 'local', enabled: true, roles: roleNames(input.roleIds) },
      })
      return jsonWithEtag(userView(user), etagOfUser(user), 201)
    }),
  ),

  http.get('/api/v1/users/:userId', ({ request, params }) =>
    handle(request, { feature: 'users' }, () => {
      const user = userAt(params)
      return jsonWithEtag(userView(user), etagOfUser(user))
    }),
  ),

  http.patch('/api/v1/users/:userId', ({ request, params }) =>
    handle(request, { feature: 'users' }, async (caller) => {
      const user = userAt(params)
      requireIfMatch(request, etagOfUser(user))
      const patch = parseProfilePatch(await readJson<unknown>(request))
      if (user.source !== 'local' && patch.namesProfile) {
        throw new MockProblem(
          409,
          'external_identity',
          'This field belongs to the identity provider and cannot be changed here',
        )
      }
      const next: UserRecord = {
        ...user,
        display_name: patch.displayName === undefined ? user.display_name : patch.displayName,
        email: patch.email === undefined ? user.email : patch.email,
        enabled: patch.enabled ?? user.enabled,
      }
      const changed = (['display_name', 'email', 'enabled'] as const).filter(
        (field) => next[field] !== user[field],
      )
      if (changed.length === 0) return jsonWithEtag(userView(user), etagOfUser(user))
      const disables = user.enabled && !next.enabled
      if (disables && isSelf(caller, user)) {
        throw selfRefusal('You cannot disable the account you are using')
      }
      if (disables && isLastAdministrator(user)) throw lastAdmin()
      // Disabling ends the sessions of the account in the same write.
      const stored = disables ? { ...next, tokensValidAfter: isoNow() } : next
      replaceUser(stored)
      audit(caller, {
        kind: 'rbac_change',
        action: 'user.update',
        target: user.username,
        detail: {
          id: user.id,
          changed,
          enabled: stored.enabled,
          previous_enabled: user.enabled,
        },
      })
      return jsonWithEtag(userView(stored), etagOfUser(stored))
    }),
  ),

  http.delete('/api/v1/users/:userId', ({ request, params }) =>
    handle(request, { feature: 'users' }, (caller) => {
      const user = userAt(params)
      checkOptionalIfMatch(request, etagOfUser(user))
      if (isSelf(caller, user)) throw selfRefusal('You cannot delete the account you are using')
      if (isLastAdministrator(user)) throw lastAdmin()
      commit({
        users: identity().users.filter((u) => u.id !== user.id),
        tokens: identity().tokens.filter((t) => t.user_id !== user.id),
      })
      audit(caller, {
        kind: 'rbac_change',
        action: 'user.delete',
        target: user.username,
        // The mock has no projects whose only admin could be the deleted account.
        detail: { id: user.id, source: user.source, projects_without_admin: [] },
      })
      return noContent()
    }),
  ),

  http.put('/api/v1/users/:userId/roles', ({ request, params }) =>
    handle(request, { feature: 'users' }, async (caller) => {
      const user = userAt(params)
      requireIfMatch(request, etagOfUser(user))
      const roleIds = parseRoleIds(await readJson<unknown>(request))
      assignable(roleIds, user.source)
      const same =
        roleIds.length === user.manualRoleIds.length &&
        roleIds.every((id) => user.manualRoleIds.includes(id))
      if (same) return jsonWithEtag(userView(user), etagOfUser(user))
      const losesAdmin =
        user.manualRoleIds.includes(ROLE_ID.admin) && !roleIds.includes(ROLE_ID.admin)
      if (losesAdmin && isSelf(caller, user)) {
        throw selfRefusal('You cannot demote the account you are using')
      }
      if (losesAdmin && isLastAdministrator(user)) throw lastAdmin()
      const next = { ...user, manualRoleIds: roleIds }
      replaceUser(next)
      audit(caller, {
        kind: 'rbac_change',
        action: 'user.roles_set',
        target: user.username,
        detail: {
          id: user.id,
          roles: roleNames(roleIds),
          previous_roles: roleNames(user.manualRoleIds),
        },
      })
      return jsonWithEtag(userView(next), etagOfUser(next))
    }),
  ),

  http.post('/api/v1/users/:userId/actions/reset-password', ({ request, params }) =>
    handle(request, { feature: 'users' }, async (caller) => {
      const user = userAt(params)
      const password = parseNewPassword(await readJson<unknown>(request))
      if (user.source !== 'local') {
        throw new MockProblem(
          409,
          'external_identity',
          'The password belongs to the identity provider',
        )
      }
      // The sessions end with the reset; the API tokens of the account stay.
      replaceUser({ ...user, password, tokensValidAfter: isoNow() })
      audit(caller, {
        kind: 'rbac_change',
        action: 'user.password_reset',
        target: user.username,
        detail: { id: user.id },
      })
      return noContent()
    }),
  ),

  http.post('/api/v1/users/:userId/actions/sign-out', ({ request, params }) =>
    handle(request, { feature: 'users' }, (caller) => {
      const user = userAt(params)
      replaceUser({ ...user, tokensValidAfter: isoNow() })
      audit(caller, {
        kind: 'token_change',
        action: 'session.revoke_all',
        target: user.username,
        detail: { id: user.id },
      })
      return noContent()
    }),
  ),
]
