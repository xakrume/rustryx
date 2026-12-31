import { http, HttpResponse, type HttpHandler } from 'msw'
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
} from './mock-http'
import {
  checkRoleReferences,
  parseRoleInput,
  pathId,
  queryFlag,
  queryText,
  type RoleBody,
} from './mock-rbac-input'
import type { RoleRecord } from './mock-seed'
import {
  audit,
  byName,
  commit,
  effectivePrivileges,
  etagOfRole,
  findRole,
  freshId,
  identity,
  reachableRoles,
  roleView,
} from './mock-store'

/** At most this many holders are named by a refusal, as on the node. */
const MAX_LISTED_HOLDERS = 100

const RBAC = 'rbac_change' as const

/** The names of the privileges and of the nested roles of a role, each in the order of names. */
function namesOf(role: RoleBody): { privileges: string[]; nested: string[] } {
  const state = identity()
  const names = (all: readonly { id: string; name: string }[], ids: readonly string[]) =>
    all
      .filter((x) => ids.includes(x.id))
      .sort(byName)
      .map((x) => x.name)
  return {
    privileges: names(state.privileges, role.privilege_ids),
    nested: names(state.roles, role.nested_role_ids),
  }
}

/** Names are compared as they are written: `Team` and `team` are two roles. */
function refuseTakenName(name: string, selfId: string | null): void {
  if (identity().roles.some((r) => r.id !== selfId && r.name === name)) {
    throw new MockProblem(409, 'already_exists', 'A role with this name already exists')
  }
}

function changedParts(before: RoleBody, after: RoleBody): string[] {
  const same = (a: readonly string[], b: readonly string[]) =>
    [...a].sort().join() === [...b].sort().join()
  return [
    ['name', before.name !== after.name],
    ['description', before.description !== after.description],
    ['privileges', !same(before.privilege_ids, after.privilege_ids)],
    ['nested_roles', !same(before.nested_role_ids, after.nested_role_ids)],
  ].flatMap(([part, differs]) => (differs === true ? [String(part)] : []))
}

/** What holds a role: the roles that nest it, the mappings that grant it, the manual holders. */
function holdersOf(role: RoleRecord) {
  const state = identity()
  const text = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)
  return {
    parents: state.roles.filter((r) => r.nested_role_ids.includes(role.id)).sort(byName),
    mappings: state.mappings
      .filter((m) => m.role_id === role.id)
      .sort((a, b) => text(a.external_group, b.external_group)),
    users: state.users
      .filter((u) => u.manualRoleIds.includes(role.id))
      .sort((a, b) => text(a.username, b.username)),
  }
}

/**
 * Stateful mock of the roles API. It answers the way the node does
 * (crates/rustryx-server/src/wiring/catalog/roles.rs), in the same order of refusals: the role
 * (404), the version (428, 412), the body and what it refers to (400), the built-in role (409),
 * the name and the cycle (409). A write that changes nothing writes nothing.
 */
export const handlers: HttpHandler[] = [
  http.get('/api/v1/roles', ({ request }) =>
    handle(request, { feature: 'roles' }, () => {
      const url = new URL(request.url)
      const q = queryText(url, 'q')
      const builtin = queryFlag(url, 'builtin')
      const roles = identity()
        .roles.filter((r) => (q === null ? true : startsWithText(r.name, q)))
        .filter((r) => (builtin === null ? true : r.builtin === builtin))
        .sort(byName)
        .map(roleView)
      return pageResponse(slice(roles, url))
    }),
  ),

  http.post('/api/v1/roles', ({ request }) =>
    handle(request, { feature: 'roles' }, async (caller) => {
      const input = parseRoleInput(await readJson<unknown>(request))
      checkRoleReferences(input)
      refuseTakenName(input.name, null)
      const role = { id: freshId(), builtin: false, ...input }
      commit({ roles: [...identity().roles, role] })
      const names = namesOf(role)
      audit(caller, {
        kind: RBAC,
        action: 'role.create',
        target: role.name,
        detail: { id: role.id, privileges: names.privileges, nested_roles: names.nested },
      })
      return jsonWithEtag(roleView(role), etagOfRole(role), 201)
    }),
  ),

  http.get('/api/v1/roles/:roleId', ({ request, params }) =>
    handle(request, { feature: 'roles' }, () => {
      const role = findRole(pathId(params.roleId))
      return jsonWithEtag(roleView(role), etagOfRole(role))
    }),
  ),

  http.put('/api/v1/roles/:roleId', ({ request, params }) =>
    handle(request, { feature: 'roles' }, async (caller) => {
      const role = findRole(pathId(params.roleId))
      requireIfMatch(request, etagOfRole(role))
      const input = parseRoleInput(await readJson<unknown>(request))
      checkRoleReferences(input)
      if (role.builtin) {
        throw new MockProblem(409, 'builtin_read_only', 'Built-in roles cannot be changed')
      }
      const next = { ...role, ...input }
      if (etagOfRole(next) === etagOfRole(role))
        return jsonWithEtag(roleView(role), etagOfRole(role))
      refuseTakenName(input.name, role.id)
      if (reachableRoles(input.nested_role_ids).has(role.id)) {
        throw new MockProblem(409, 'role_cycle', 'The nesting of roles would form a cycle')
      }
      const [before, after] = [namesOf(role), namesOf(next)]
      commit({ roles: identity().roles.map((r) => (r.id === role.id ? next : r)) })
      audit(caller, {
        kind: RBAC,
        action: 'role.update',
        target: next.name,
        detail: {
          id: role.id,
          changed: changedParts(role, next),
          previous_name: role.name,
          privileges: after.privileges,
          previous_privileges: before.privileges,
          nested_roles: after.nested,
          previous_nested_roles: before.nested,
        },
      })
      return jsonWithEtag(roleView(next), etagOfRole(next))
    }),
  ),

  http.delete('/api/v1/roles/:roleId', ({ request, params }) =>
    handle(request, { feature: 'roles' }, (caller) => {
      const force = queryFlag(new URL(request.url), 'force') ?? false
      const role = findRole(pathId(params.roleId))
      checkOptionalIfMatch(request, etagOfRole(role))
      if (role.builtin) {
        throw new MockProblem(409, 'builtin_read_only', 'Built-in roles cannot be deleted')
      }
      const state = identity()
      const { parents, mappings, users } = holdersOf(role)
      if (!force && parents.length + mappings.length + users.length > 0) {
        const dependents = [
          ...parents.map((r) => ({ kind: 'role', id: r.id, name: r.name })),
          ...mappings.map((m) => ({ kind: 'idp_group_mapping', id: m.id, name: m.external_group })),
          ...users.map((u) => ({ kind: 'user', id: u.id, name: u.username })),
        ]
        throw new MockProblem(
          409,
          'resource_in_use',
          'The object is used by other objects, nothing was changed',
          { details: { dependents: dependents.slice(0, MAX_LISTED_HOLDERS) } },
        )
      }
      commit({
        roles: state.roles
          .filter((r) => r.id !== role.id)
          .map((r) => ({
            ...r,
            nested_role_ids: r.nested_role_ids.filter((n) => n !== role.id),
          })),
        // The rows a group mapping wrote go with the role, forced or not.
        users: state.users.map((u) => ({
          ...u,
          manualRoleIds: u.manualRoleIds.filter((r) => r !== role.id),
          external: u.external.filter((e) => e.roleId !== role.id),
        })),
        mappings: state.mappings.filter((m) => m.role_id !== role.id),
      })
      audit(caller, {
        kind: RBAC,
        action: 'role.delete',
        target: role.name,
        detail: {
          id: role.id,
          force,
          removed_from: {
            roles: parents.length,
            group_mappings: mappings.length,
            users: users.length,
          },
        },
      })
      return noContent()
    }),
  ),

  http.get('/api/v1/roles/:roleId/effective-privileges', ({ request, params }) =>
    handle(request, { feature: 'roles' }, () =>
      HttpResponse.json({ items: effectivePrivileges(findRole(pathId(params.roleId))) }),
    ),
  ),
]
