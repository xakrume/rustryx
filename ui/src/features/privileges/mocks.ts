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
} from '@/features/roles/mock-http'
import {
  parsePrivilegeInput,
  pathId,
  queryFlag,
  queryKind,
  queryText,
} from '@/features/roles/mock-rbac-input'
import {
  audit,
  byName,
  commit,
  etagOfPrivilege,
  findPrivilege,
  freshId,
  identity,
  privilegeView,
} from '@/features/roles/mock-store'

/** At most this many roles are named by a refusal, as on the node. */
const MAX_LISTED_HOLDERS = 100

const RBAC = 'rbac_change' as const

/** Names are compared as they are written: `Read` and `read` are two privileges. */
function refuseTakenName(name: string, selfId: string | null): void {
  if (identity().privileges.some((p) => p.id !== selfId && p.name === name)) {
    throw new MockProblem(409, 'already_exists', 'A privilege with this name already exists')
  }
}

/**
 * Stateful mock of the privileges API. It answers the way the node does
 * (crates/rustryx-server/src/wiring/catalog/privileges.rs), in the same order of refusals: the
 * privilege (404), the version (428, 412), the body (400), the built-in privilege (409), the
 * name (409). The repository a grant names need not exist. A write that changes nothing writes
 * nothing.
 */
export const handlers: HttpHandler[] = [
  http.get('/api/v1/privileges', ({ request }) =>
    handle(request, { feature: 'privileges' }, () => {
      const url = new URL(request.url)
      const q = queryText(url, 'q')
      const kind = queryKind(url)
      const repository = queryText(url, 'repository')
      const builtin = queryFlag(url, 'builtin')
      const items = identity()
        .privileges.filter((p) => (q === null ? true : startsWithText(p.name, q)))
        .filter((p) => (kind === null ? true : p.grant.type === kind))
        // The name a grant stores: `*` selects the grants on every repository, not every grant.
        .filter((p) =>
          repository === null
            ? true
            : p.grant.type !== 'admin' && p.grant.repository === repository,
        )
        .filter((p) => (builtin === null ? true : p.builtin === builtin))
        .sort(byName)
        .map(privilegeView)
      return pageResponse(slice(items, url))
    }),
  ),

  http.post('/api/v1/privileges', ({ request }) =>
    handle(request, { feature: 'privileges' }, async (caller) => {
      const input = parsePrivilegeInput(await readJson<unknown>(request))
      refuseTakenName(input.name, null)
      const privilege = { id: freshId(), builtin: false, ...input }
      commit({ privileges: [...identity().privileges, privilege] })
      audit(caller, {
        kind: RBAC,
        action: 'privilege.create',
        target: privilege.name,
        detail: { id: privilege.id, grant: privilege.grant, actions: privilege.actions },
      })
      return jsonWithEtag(privilegeView(privilege), etagOfPrivilege(privilege), 201)
    }),
  ),

  http.get('/api/v1/privileges/:privilegeId', ({ request, params }) =>
    handle(request, { feature: 'privileges' }, () => {
      const privilege = findPrivilege(pathId(params.privilegeId))
      return jsonWithEtag(privilegeView(privilege), etagOfPrivilege(privilege))
    }),
  ),

  http.put('/api/v1/privileges/:privilegeId', ({ request, params }) =>
    handle(request, { feature: 'privileges' }, async (caller) => {
      const privilege = findPrivilege(pathId(params.privilegeId))
      const etag = etagOfPrivilege(privilege)
      requireIfMatch(request, etag)
      const input = parsePrivilegeInput(await readJson<unknown>(request))
      if (privilege.builtin) {
        throw new MockProblem(409, 'builtin_read_only', 'Built-in privileges cannot be changed')
      }
      const next = { ...privilege, ...input }
      if (etagOfPrivilege(next) === etag) return jsonWithEtag(privilegeView(privilege), etag)
      refuseTakenName(input.name, privilege.id)
      const changed = (['name', 'description', 'grant', 'actions'] as const).filter(
        (part) => JSON.stringify(privilege[part]) !== JSON.stringify(next[part]),
      )
      commit({ privileges: identity().privileges.map((p) => (p.id === privilege.id ? next : p)) })
      audit(caller, {
        kind: RBAC,
        action: 'privilege.update',
        target: next.name,
        detail: {
          id: privilege.id,
          changed,
          previous_name: privilege.name,
          grant: next.grant,
          previous_grant: privilege.grant,
          actions: next.actions,
          previous_actions: privilege.actions,
        },
      })
      return jsonWithEtag(privilegeView(next), etagOfPrivilege(next))
    }),
  ),

  http.delete('/api/v1/privileges/:privilegeId', ({ request, params }) =>
    handle(request, { feature: 'privileges' }, (caller) => {
      const force = queryFlag(new URL(request.url), 'force') ?? false
      const privilege = findPrivilege(pathId(params.privilegeId))
      checkOptionalIfMatch(request, etagOfPrivilege(privilege))
      if (privilege.builtin) {
        throw new MockProblem(409, 'builtin_read_only', 'Built-in privileges cannot be deleted')
      }
      const state = identity()
      const roles = state.roles.filter((r) => r.privilege_ids.includes(privilege.id)).sort(byName)
      if (!force && roles.length > 0) {
        const dependents = roles.map((r) => ({ kind: 'role', id: r.id, name: r.name }))
        throw new MockProblem(
          409,
          'resource_in_use',
          'The object is used by other objects, nothing was changed',
          { details: { dependents: dependents.slice(0, MAX_LISTED_HOLDERS) } },
        )
      }
      commit({
        privileges: state.privileges.filter((p) => p.id !== privilege.id),
        roles: state.roles.map((r) => ({
          ...r,
          privilege_ids: r.privilege_ids.filter((p) => p !== privilege.id),
        })),
      })
      audit(caller, {
        kind: RBAC,
        action: 'privilege.delete',
        target: privilege.name,
        detail: { id: privilege.id, force, removed_from_roles: roles.length },
      })
      return noContent()
    }),
  ),
]
