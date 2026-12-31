import { beforeEach, describe, expect, it } from 'vitest'
import { nth } from '@/test/api-json'
import { commit, identity } from './mock-store'
import { call, idOf, readEtag, useIdentityMock, type Reply } from './test-support'

beforeEach(() => {
  useIdentityMock()
})

async function roleId(name: string): Promise<string> {
  return idOf(name, (await call('GET', '/api/v1/roles')).json.items)
}

async function privilegeId(name: string): Promise<string> {
  return idOf(name, (await call('GET', '/api/v1/privileges?limit=1000')).json.items)
}

/** The first field error of a refusal as `pointer code`. */
const fault = (reply: Reply): string => {
  const first = nth(reply.json.error.details.fields, 0)
  return `${first.field} ${first.code}`
}

const names = (reply: Reply): string[] => reply.json.items.map((i: { name: string }) => i.name)

const MISSING = '0192f6c4-5a1e-7000-8000-00000000ffff'

describe('roles mock', () => {
  it('lists, filters and pages roles in the order of the node', async () => {
    const all = await call('GET', '/api/v1/roles')
    expect(all.status).toBe(200)
    expect(names(all)).toContain('nx-admin')
    expect([...names(all)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))).toEqual(names(all))
    expect((await call('GET', '/api/v1/roles?q=NPM')).json.items).toHaveLength(1)
    const custom = await call('GET', '/api/v1/roles?builtin=false')
    expect(custom.json.items.every((r: { builtin: boolean }) => !r.builtin)).toBe(true)
    const first = await call('GET', '/api/v1/roles?limit=2')
    expect(first.json.next).not.toBeNull()
    const pageToken = first.json.next
    if (pageToken === null) throw new Error('expected a page token')
    const second = await call('GET', `/api/v1/roles?limit=2&after=${pageToken}`)
    expect(second.status).toBe(200)
    for (const query of ['limit=0', 'q=', `q=${'x'.repeat(129)}`, 'builtin=perhaps']) {
      const refused = await call('GET', `/api/v1/roles?${query}`)
      expect([query, refused.json.error.code]).toEqual([query, 'invalid_query'])
    }
    expect((await call('GET', '/api/v1/roles?after=x')).json.error.code).toBe('invalid_page_token')
  })

  it('must_name_every_problem_of_a_body_with_the_codes_of_the_node', async () => {
    const post = (body: unknown) => call('POST', '/api/v1/roles', { body })
    expect(fault(await post({ name: ' ' }))).toBe('/name required')
    expect(fault(await post({}))).toBe('/name required')
    expect(fault(await post({ name: 7 }))).toBe('/name invalid_type')
    expect(fault(await post({ name: 'x'.repeat(129) }))).toBe('/name too_long')
    expect(fault(await post({ name: 'a\nb' }))).toBe('/name invalid_characters')
    expect(fault(await post({ name: 'a', description: 'x'.repeat(1025) }))).toBe(
      '/description too_long',
    )
    expect(fault(await post({ name: 'a', privilege_ids: 'all' }))).toBe(
      '/privilege_ids invalid_type',
    )
    expect(fault(await post({ name: 'a', privilege_ids: ['nope'] }))).toBe(
      '/privilege_ids/0 invalid_type',
    )
    expect(fault(await post({ name: 'a', nested_role_ids: Array(65).fill(MISSING) }))).toBe(
      '/nested_role_ids too_many',
    )
    expect(fault(await post({ name: 'a', builtin: true }))).toBe('/builtin unknown_field')
    const several = await post({ name: '', description: 3, extra: 1 })
    expect(several.json.error.details.fields).toHaveLength(3)
    expect((await post([])).json.error.code).toBe('invalid_input')
  })

  it('must_refuse_what_a_custom_role_may_not_refer_to', async () => {
    const post = (body: unknown) => call('POST', '/api/v1/roles', { body })
    expect(fault(await post({ name: 'x', privilege_ids: [MISSING] }))).toBe(
      '/privilege_ids unknown',
    )
    expect(fault(await post({ name: 'x', nested_role_ids: [MISSING] }))).toBe(
      '/nested_role_ids unknown',
    )
    const all = await privilegeId('nx-all')
    expect(fault(await post({ name: 'x', privilege_ids: [all] }))).toBe(
      '/privilege_ids not_attachable',
    )
    for (const name of ['nx-admin', 'nx-anonymous']) {
      const nested = await post({ name: 'x', nested_role_ids: [await roleId(name)] })
      expect(fault(nested)).toBe('/nested_role_ids not_nestable')
    }
    const developer = await roleId('nx-developer')
    expect((await post({ name: 'x', nested_role_ids: [developer] })).status).toBe(201)
  })

  it('compares names as they are written', async () => {
    const other = await call('POST', '/api/v1/roles', { body: { name: 'NX-Admin' } })
    expect(other.status).toBe(201)
    const duplicate = await call('POST', '/api/v1/roles', { body: { name: 'nx-admin' } })
    expect(duplicate.status).toBe(409)
    expect(duplicate.json.error.code).toBe('already_exists')
  })

  it('creates, reads with an ETag and replaces only with the matching one', async () => {
    const read = await privilegeId('npm-read')
    const write = await privilegeId('npm-write')
    const created = await call('POST', '/api/v1/roles', {
      body: { name: 'qa', description: 'QA', privilege_ids: [write, read, write] },
    })
    expect(created.status).toBe(201)
    expect(created.json.privilege_ids).toEqual([read, write].sort())
    expect(created.json.privileges.map((p: { name: string }) => p.name)).toEqual([
      'npm-read',
      'npm-write',
    ])
    const path = `/api/v1/roles/${created.json.id}`
    const { etag } = await readEtag(path)
    expect(etag).toMatch(/^"mock-/)
    expect(created.headers.get('etag')).toBe(etag)
    const body = { name: 'qa-team', description: '', privilege_ids: [], nested_role_ids: [] }
    expect((await call('PUT', path, { body })).status).toBe(428)
    expect((await call('PUT', path, { body, headers: { 'if-match': '"stale"' } })).status).toBe(412)
    const saved = await call('PUT', path, { body, headers: { 'if-match': etag } })
    expect(saved.status).toBe(200)
    expect(saved.json.name).toBe('qa-team')
    expect(saved.headers.get('etag')).not.toBe(etag)
    expect((await call('GET', `/api/v1/roles/${MISSING}`)).json.error.code).toBe('role_not_found')
    expect((await call('GET', '/api/v1/roles/missing')).json.error.code).toBe('invalid_path')
  })

  it('must_write_nothing_when_a_replacement_changes_nothing', async () => {
    const maven = await roleId('maven-publishers')
    const path = `/api/v1/roles/${maven}`
    const { etag, json } = await readEtag(path)
    const before = identity().audit.length
    const body = {
      name: json.name,
      description: json.description,
      privilege_ids: [...json.privilege_ids].reverse(),
      nested_role_ids: json.nested_role_ids,
    }
    const same = await call('PUT', path, { body, headers: { 'if-match': etag } })
    expect(same.status).toBe(200)
    expect(same.headers.get('etag')).toBe(etag)
    expect(identity().audit.length).toBe(before)
  })

  it('keeps built-in roles read only and rejects a cycle', async () => {
    const admin = await roleId('nx-admin')
    const { etag } = await readEtag(`/api/v1/roles/${admin}`)
    // The body is checked before the built-in role is refused, as the node does.
    const invalid = await call('PUT', `/api/v1/roles/${admin}`, {
      body: { name: '' },
      headers: { 'if-match': etag },
    })
    expect(invalid.json.error.code).toBe('invalid_input')
    const put = await call('PUT', `/api/v1/roles/${admin}`, {
      body: { name: 'nx-admin' },
      headers: { 'if-match': etag },
    })
    expect(put.json.error.code).toBe('builtin_read_only')
    expect((await call('DELETE', `/api/v1/roles/${admin}`)).json.error.code).toBe(
      'builtin_read_only',
    )

    const maven = await roleId('maven-publishers')
    const managers = await roleId('release-managers')
    const read = await readEtag(`/api/v1/roles/${maven}`)
    const cycle = await call('PUT', `/api/v1/roles/${maven}`, {
      body: { name: 'maven-publishers', nested_role_ids: [managers] },
      headers: { 'if-match': read.etag },
    })
    expect(cycle.status).toBe(409)
    expect(cycle.json.error.code).toBe('role_cycle')
  })

  it('refuses to delete a role in use unless forced, and the force removes the assignments', async () => {
    const maven = await roleId('maven-publishers')
    const refused = await call('DELETE', `/api/v1/roles/${maven}`)
    expect(refused.status).toBe(409)
    expect(refused.json.error.code).toBe('resource_in_use')
    const dependents: { kind: string; id: string | null; name: string }[] =
      refused.json.error.details.dependents
    // The node names what holds the role: parent roles, then group mappings, then users.
    const kinds = dependents.map((d) => d.kind)
    expect([...new Set(kinds)]).toEqual(['role', 'idp_group_mapping', 'user'])
    expect(dependents.every((d) => d.id !== null && d.name !== '')).toBe(true)
    expect(dependents.find((d) => d.kind === 'role')?.name).toBe('release-managers')
    expect((await call('DELETE', `/api/v1/roles/${maven}?force=1`)).json.error.code).toBe(
      'invalid_query',
    )
    const forced = await call('DELETE', `/api/v1/roles/${maven}?force=true`)
    expect(forced.status).toBe(204)
    expect((await call('GET', `/api/v1/roles/${maven}`)).status).toBe(404)
    const bob = nth((await call('GET', '/api/v1/users?q=bob')).json.items, 0)
    expect(bob.roles.map((r: { role: { name: string } }) => r.role.name)).not.toContain(
      'maven-publishers',
    )
  })

  it('must_name_at_most_a_hundred_holders_of_a_role', async () => {
    const created = await call('POST', '/api/v1/roles', { body: { name: 'crowded' } })
    const template = nth(identity().users, 0)
    const crowd = Array.from({ length: 120 }, (_, n) => ({
      ...template,
      id: `0192f6c4-5a1e-7000-8000-0000000a${n.toString(16).padStart(4, '0')}`,
      username: `crowd-${String(n).padStart(3, '0')}`,
      manualRoleIds: [created.json.id],
      external: [],
    }))
    commit({ users: [...identity().users, ...crowd] })
    const refused = await call('DELETE', `/api/v1/roles/${created.json.id}`)
    expect(refused.json.error.details.dependents).toHaveLength(100)
    expect(nth(refused.json.error.details.dependents, 99).name).toBe('crowd-099')
    const shown = await call('GET', `/api/v1/roles/${created.json.id}`)
    expect(shown.json.assigned_users).toBe(120)
  })

  it('deletes an unused role with a matching optional If-Match only', async () => {
    const created = await call('POST', '/api/v1/roles', { body: { name: 'tmp' } })
    const path = `/api/v1/roles/${created.json.id}`
    expect((await call('DELETE', path, { headers: { 'if-match': '"stale"' } })).status).toBe(412)
    expect((await call('DELETE', path)).status).toBe(204)
  })

  it('computes the effective privileges through nesting, each once and by name', async () => {
    const managers = await roleId('release-managers')
    const reply = await call('GET', `/api/v1/roles/${managers}/effective-privileges`)
    const listed = names(reply)
    expect(listed).toEqual(
      expect.arrayContaining(['raw-all', 'maven-releases-write', 'docker-push']),
    )
    expect([...new Set(listed)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))).toEqual(listed)
  })

  it('answers 403 to a user who is not an administrator', async () => {
    useIdentityMock('alice')
    expect((await call('GET', '/api/v1/roles')).json.error.code).toBe('forbidden')
  })

  it('fails on request with the chaos switch', async () => {
    window.sessionStorage.setItem('ryx-mock-chaos', 'roles:503')
    const down = await call('GET', '/api/v1/roles')
    expect(down.status).toBe(503)
    expect(down.headers.get('retry-after')).toBe('5')
    window.sessionStorage.setItem('ryx-mock-chaos', 'roles:429,users:403')
    expect((await call('GET', '/api/v1/roles')).status).toBe(429)
    expect((await call('GET', '/api/v1/users')).status).toBe(403)
    window.sessionStorage.setItem('ryx-mock-chaos', 'roles:200')
    expect((await call('GET', '/api/v1/roles')).status).toBe(200)
  })
})

describe('privileges mock', () => {
  const view = { type: 'repository-view', repository: '*', format: null }
  const post = (body: unknown) => call('POST', '/api/v1/privileges', { body })

  it('lists with filters', async () => {
    const all = await call('GET', '/api/v1/privileges')
    expect(all.json.items.length).toBeGreaterThan(10)
    expect((await call('GET', '/api/v1/privileges?kind=admin')).json.items).toHaveLength(1)
    expect((await call('GET', '/api/v1/privileges?builtin=true')).json.items).toHaveLength(3)
    expect((await call('GET', '/api/v1/privileges?q=maven')).json.items).toHaveLength(2)
    const star = await call('GET', '/api/v1/privileges?repository=*')
    expect(
      star.json.items.every((p: { grant: { repository: string } }) => p.grant.repository === '*'),
    ).toBe(true)
    // The name of the repository as a grant stores it, not a part of it.
    const exact = await call('GET', '/api/v1/privileges?repository=maven-releases')
    expect(exact.json.items.length).toBeGreaterThan(0)
    expect((await call('GET', '/api/v1/privileges?repository=maven')).json.items).toHaveLength(0)
    for (const query of ['kind=everything', 'q=', 'repository=', 'limit=0']) {
      const refused = await call('GET', `/api/v1/privileges?${query}`)
      expect([query, refused.json.error.code]).toEqual([query, 'invalid_query'])
    }
  })

  it('must_check_a_body_with_the_codes_of_the_node', async () => {
    const body = (change: Record<string, unknown>) => ({
      name: 'a',
      grant: view,
      actions: ['read'],
      ...change,
    })
    const cases: [Record<string, unknown>, string][] = [
      [{ grant: { type: 'admin' } }, '/grant/type not_creatable'],
      [{ grant: { type: 'application', area: 'users' } }, '/grant/type invalid'],
      [{ grant: undefined }, '/grant required'],
      [{ grant: { repository: '*' } }, '/grant/type required'],
      [{ grant: { type: 'repository-view', repository: '*' } }, '/grant/format required'],
      [{ grant: { ...view, format: 'zip' } }, '/grant/format invalid'],
      [{ grant: { ...view, repository: '' } }, '/grant/repository required'],
      [{ grant: { ...view, repository: 'raw-*' } }, '/grant/repository invalid'],
      [{ grant: { ...view, selector_id: MISSING } }, '/grant/selector_id unknown_field'],
      [
        { grant: { type: 'repository-content-selector', repository: '*', selector_id: 'nope' } },
        '/grant/selector_id invalid_type',
      ],
      [
        { grant: { type: 'repository-content-selector', repository: '*', selector_id: MISSING } },
        '/grant/selector_id unknown',
      ],
      [{ actions: [] }, '/actions required'],
      [{ actions: undefined }, '/actions required'],
      [{ actions: ['read', 'own'] }, '/actions/1 invalid'],
      [{ actions: ['read', 'read'] }, '/actions/1 duplicate'],
      [{ name: '' }, '/name required'],
      [{ builtin: true }, '/builtin unknown_field'],
    ]
    for (const [change, expected] of cases) {
      expect([JSON.stringify(change), fault(await post(body(change)))]).toEqual([
        JSON.stringify(change),
        expected,
      ])
    }
  })

  it('accepts a repository that does not exist yet and compares names as written', async () => {
    const later = await post({
      name: 'later',
      grant: { ...view, repository: 'not-created-yet' },
      actions: ['read', 'browse'],
    })
    expect(later.status).toBe(201)
    expect(later.json.actions).toEqual(['browse', 'read'])
    expect((await post({ name: 'NPM-READ', grant: view, actions: ['read'] })).status).toBe(201)
    const duplicate = await post({ name: 'npm-read', grant: view, actions: ['read'] })
    expect(duplicate.json.error.code).toBe('already_exists')
  })

  it('creates, replaces with the ETag, protects built-ins and detaches on force delete', async () => {
    const created = await post({
      name: 'raw-read',
      grant: { type: 'repository-view', repository: 'raw-releases', format: 'raw' },
      actions: ['browse', 'read'],
    })
    expect(created.status).toBe(201)
    const path = `/api/v1/privileges/${created.json.id}`
    const { etag, json } = await readEtag(path)
    const same = {
      name: json.name,
      description: '',
      grant: json.grant,
      actions: ['read', 'browse'],
    }
    const unchanged = await call('PUT', path, { body: same, headers: { 'if-match': etag } })
    expect([unchanged.status, unchanged.headers.get('etag')]).toEqual([200, etag])
    const body = { name: json.name, description: 'x', grant: json.grant, actions: ['read'] }
    expect((await call('PUT', path, { body, headers: { 'if-match': etag } })).status).toBe(200)
    expect((await call('PUT', path, { body, headers: { 'if-match': etag } })).status).toBe(412)

    const builtin = nth((await call('GET', '/api/v1/privileges?builtin=true')).json.items, 0)
    const bPath = `/api/v1/privileges/${builtin.id}`
    const read = await readEtag(bPath)
    const put = await call('PUT', bPath, {
      body: { name: builtin.name, grant: view, actions: builtin.actions },
      headers: { 'if-match': read.etag },
    })
    expect(put.json.error.code).toBe('builtin_read_only')
    expect((await call('DELETE', bPath)).json.error.code).toBe('builtin_read_only')

    const npm = nth((await call('GET', '/api/v1/privileges?q=npm-read')).json.items, 0)
    const refused = await call('DELETE', `/api/v1/privileges/${npm.id}`)
    expect(refused.json.error.code).toBe('resource_in_use')
    expect(nth(refused.json.error.details.dependents, 0).kind).toBe('role')
    expect((await call('DELETE', `/api/v1/privileges/${npm.id}?force=true`)).status).toBe(204)
    expect((await call('GET', `/api/v1/privileges/${npm.id}`)).json.error.code).toBe(
      'privilege_not_found',
    )
    expect((await call('GET', '/api/v1/privileges/npm-read')).json.error.code).toBe('invalid_path')
  })
})

describe('content selectors mock', () => {
  it('validates, tests and previews an expression', async () => {
    const ok = await call('POST', '/api/v1/content-selectors/validate', {
      body: { expression: 'format == "maven2" && path.startsWith("/com/")' },
    })
    expect(ok.json).toEqual({ valid: true, errors: [] })
    const bad = await call('POST', '/api/v1/content-selectors/validate', {
      body: { expression: 'format == "maven2" &&' },
    })
    expect(bad.json.valid).toBe(false)
    expect(nth(bad.json.errors, 0).kind).toBe('syntax')
    expect(nth(bad.json.errors, 0).offset).toBeGreaterThan(0)

    const samples = [
      {
        format: 'maven2',
        path: '/com/example/a.jar',
        repository: 'r',
        coordinate: { group: 'com.example', name: 'a', version: '1' },
      },
      { format: 'npm', path: '/x', repository: 'r' },
      {
        format: 'docker',
        path: '/v2/x',
        repository: 'r',
        coordinate: { group: null, name: null, version: null },
      },
    ]
    const tested = await call('POST', '/api/v1/content-selectors/test', {
      body: { expression: 'format == "maven2" || coordinate.name == "x"', samples },
    })
    expect(tested.json.results.map((r: { result: string }) => r.result)).toEqual([
      'match',
      'unknown',
      'unknown',
    ])
    expect(nth(tested.json.results, 1).reason).toContain('coordinate.name')
    const invalid = await call('POST', '/api/v1/content-selectors/test', {
      body: { expression: '(', samples },
    })
    expect(invalid.json.valid).toBe(false)
    expect(
      (
        await call('POST', '/api/v1/content-selectors/test', {
          body: { expression: 'format == "npm"', samples: [] },
        })
      ).status,
    ).toBe(400)

    const preview = await call('POST', '/api/v1/content-selectors/preview', {
      body: { expression: 'path.startsWith("/com/example/")', repository: 'maven-releases' },
    })
    expect(preview.json.items.length).toBeGreaterThan(0)
    expect(
      (
        await call('POST', '/api/v1/content-selectors/preview', {
          body: { expression: 'x', repository: 'maven-releases' },
        })
      ).json.valid,
    ).toBe(false)
    expect(
      (
        await call('POST', '/api/v1/content-selectors/preview', {
          body: { expression: 'format == "x"', repository: 'nope' },
        })
      ).status,
    ).toBe(404)
    const language = await call('GET', '/api/v1/content-selectors/language')
    expect(language.json.limits.max_expression_bytes).toBe(1024)
  })

  it('creates, rejects a bad expression with compile errors, updates and deletes', async () => {
    const bad = await call('POST', '/api/v1/content-selectors', {
      body: { name: 'bad', expression: 'path ==' },
    })
    expect(bad.status).toBe(400)
    expect(bad.json.error.code).toBe('invalid_selector')
    expect(nth(bad.json.error.details.compile_errors, 0).message).toContain('syntax')
    expect(
      (
        await call('POST', '/api/v1/content-selectors', {
          body: { name: '', expression: 'format == "x"' },
        })
      ).status,
    ).toBe(400)
    expect(
      (
        await call('POST', '/api/v1/content-selectors', {
          body: { name: 'internal-libs', expression: 'format == "x"' },
        })
      ).json.error.code,
    ).toBe('already_exists')

    const created = await call('POST', '/api/v1/content-selectors', {
      body: { name: 'npm-only', expression: 'format == "npm"' },
    })
    expect(created.status).toBe(201)
    const path = `/api/v1/content-selectors/${created.json.id}`
    const { etag } = await readEtag(path)
    const body = { name: 'npm-only', description: 'd', expression: 'format in ["npm", "pypi"]' }
    expect((await call('PUT', path, { body, headers: { 'if-match': etag } })).status).toBe(200)
    expect((await call('PUT', path, { body, headers: { 'if-match': etag } })).status).toBe(412)
    expect((await call('DELETE', path)).status).toBe(204)

    const used = nth((await call('GET', '/api/v1/content-selectors?q=internal')).json.items, 0)
    const blocked = await call('DELETE', `/api/v1/content-selectors/${used.id}`)
    expect(blocked.json.error.code).toBe('resource_in_use')
    expect(nth(blocked.json.error.details.dependents, 0).kind).toBe('privilege')
    expect((await call('GET', '/api/v1/content-selectors/missing')).json.error.code).toBe(
      'content_selector_not_found',
    )
  })
})
