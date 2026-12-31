import type { components } from '@/api/schema'
import {
  chars,
  checked,
  CONTROL,
  fieldsOf,
  finish,
  isUuid,
  wrongType,
  type Fault,
  type Fields,
  type Problem,
} from '@/features/users/mock-input'
import { invalidInput, MockProblem } from './mock-http'
import { ROLE_ID } from './mock-seed'
import { identity } from './mock-store'

/**
 * The bodies and the queries of the role and privilege operations, checked the way the node
 * checks them (crates/rustryx-server/src/wiring/catalog/roles and privileges): a body that is
 * no object is refused, every other problem is a field error with a JSON pointer, all problems
 * of one body are reported together, and the codes are the node's.
 */
type S = components['schemas']

const FORMATS: readonly S['RepoFormat'][] = [
  'maven2',
  'npm',
  'pypi',
  'docker',
  'oci',
  'helm',
  'raw',
  'pub',
  'rpm',
  'apt',
  'apk',
]
const ACTIONS: readonly S['Action'][] = ['browse', 'read', 'write', 'delete']
const KINDS = ['admin', 'repository-view', 'repository-content-selector']

/** A repository name as the node parses one. */
const REPOSITORY = /^[A-Za-z0-9][A-Za-z0-9._-]*$/
/** A control character other than a line break or a tab. */
const CONTROL_IN_TEXT = /(?![\n\r\t])\p{Cc}/u

const isFields = (value: unknown): value is Fields =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

function nameProblem(name: string): Problem {
  if (name.trim() === '') return ['required', 'Enter a name']
  if (chars(name) > 128) return ['too_long', 'The name may have at most 128 characters']
  if (CONTROL.test(name)) {
    return ['invalid_characters', 'The name must not hold control characters']
  }
  return null
}

function descriptionProblem(text: string): Problem {
  if (chars(text) > 1024) {
    return ['too_long', 'The description may have at most 1024 characters']
  }
  if (CONTROL_IN_TEXT.test(text)) {
    return [
      'invalid_characters',
      'The description must not hold control characters other than line breaks and tabs',
    ]
  }
  return null
}

function nameAndDescription(fields: Fields, faults: Fault[]): [string, string] {
  let name = ''
  if ('name' in fields) name = checked(fields.name, '/name', nameProblem, faults) ?? ''
  else faults.push({ field: '/name', code: 'required', message: 'Enter a name' })
  const description =
    'description' in fields
      ? checked(fields.description, '/description', descriptionProblem, faults)
      : ''
  return [name, description ?? '']
}

/** A list of at most `max` ids, each once and in the order of the ids. */
function ids(fields: Fields, name: string, max: number, faults: Fault[]): string[] {
  if (!(name in fields)) return []
  const [value, field] = [fields[name], `/${name}`]
  if (!Array.isArray(value)) {
    faults.push(wrongType(field, 'a list of ids'))
    return []
  }
  if (value.length > max) {
    faults.push({ field, code: 'too_many', message: `At most ${max} ids` })
    return []
  }
  const found = new Set<string>()
  value.forEach((item: unknown, index) => {
    if (typeof item === 'string' && isUuid(item)) found.add(item.toLowerCase())
    else faults.push(wrongType(`${field}/${index}`, 'an id'))
  })
  return [...found].sort()
}

export interface RoleBody {
  name: string
  description: string
  privilege_ids: string[]
  nested_role_ids: string[]
}

/** `RoleInput` of the contract. */
export function parseRoleInput(body: unknown): RoleBody {
  const faults: Fault[] = []
  const fields = fieldsOf(body, ['name', 'description', 'privilege_ids', 'nested_role_ids'], faults)
  const [name, description] = nameAndDescription(fields, faults)
  const privilege_ids = ids(fields, 'privilege_ids', 256, faults)
  const nested_role_ids = ids(fields, 'nested_role_ids', 64, faults)
  finish(faults)
  return { name, description, privilege_ids, nested_role_ids }
}

const refusal = (field: string, code: string, message: string): MockProblem =>
  invalidInput([{ field, code, message }])

/**
 * What a custom role may refer to: every privilege and role exists, the privilege that grants
 * everything stays with `nx-admin`, and `nx-admin` and `nx-anonymous` are nested nowhere.
 */
export function checkRoleReferences(input: RoleBody): void {
  const state = identity()
  for (const id of input.privilege_ids) {
    const privilege = state.privileges.find((p) => p.id === id)
    if (!privilege) throw refusal('/privilege_ids', 'unknown', 'A privilege does not exist')
    if (privilege.grant.type === 'admin') {
      throw refusal(
        '/privilege_ids',
        'not_attachable',
        'The privilege that grants everything belongs to nx-admin alone',
      )
    }
  }
  for (const id of input.nested_role_ids) {
    if (!state.roles.some((r) => r.id === id)) {
      throw refusal('/nested_role_ids', 'unknown', 'A role does not exist')
    }
    if (id === ROLE_ID.admin || id === ROLE_ID.anonymous) {
      throw refusal(
        '/nested_role_ids',
        'not_nestable',
        'nx-admin and nx-anonymous cannot be nested in another role',
      )
    }
  }
}

function grantFields(grant: Fields, known: readonly string[], faults: Fault[]): void {
  for (const name of Object.keys(grant)) {
    if (!known.includes(name)) {
      faults.push({
        field: `/grant/${name}`,
        code: 'unknown_field',
        message: 'The grant has no such field',
      })
    }
  }
}

/** `repository` of a grant: the name of a repository, which need not exist yet, or `*`. */
function repository(grant: Fields, faults: Fault[]): string {
  const field = '/grant/repository'
  const required = { field, code: 'required', message: 'Name a repository, or * for every one' }
  if (!('repository' in grant)) {
    faults.push(required)
    return ''
  }
  const name = grant.repository
  if (typeof name !== 'string') {
    faults.push(wrongType(field, 'a text'))
    return ''
  }
  const valid = REPOSITORY.test(name) && !name.includes('..') && !name.endsWith('.')
  if (name === '') faults.push(required)
  else if (chars(name) > 128) {
    faults.push({
      field,
      code: 'too_long',
      message: 'The repository name may have at most 128 characters',
    })
  } else if (name !== '*' && !valid) {
    faults.push({
      field,
      code: 'invalid',
      message: 'Enter the name of a repository, or * alone for every repository',
    })
  }
  return name
}

function format(grant: Fields, faults: Fault[]): S['RepoFormat'] | null {
  const field = '/grant/format'
  if (!('format' in grant)) {
    faults.push({ field, code: 'required', message: 'Name a format, or null for every format' })
    return null
  }
  const value = grant.format
  if (value === null) return null
  if (typeof value !== 'string') {
    faults.push(wrongType(field, 'a text'))
    return null
  }
  const known = FORMATS.find((f) => f === value)
  if (!known) faults.push({ field, code: 'invalid', message: 'There is no such format' })
  return known ?? null
}

function selector(grant: Fields, faults: Fault[]): string {
  const field = '/grant/selector_id'
  if (!('selector_id' in grant)) {
    faults.push({ field, code: 'required', message: 'Name a content selector' })
    return ''
  }
  const value = grant.selector_id
  if (typeof value !== 'string' || !isUuid(value)) {
    faults.push(wrongType(field, 'the id of a content selector'))
    return ''
  }
  return value.toLowerCase()
}

/** `grant`: one of the two kinds a client may create. */
function grantOf(fields: Fields, faults: Fault[]): S['PrivilegeGrant'] | null {
  const typeField = '/grant/type'
  if (!('grant' in fields)) {
    faults.push({
      field: '/grant',
      code: 'required',
      message: 'Say what the privilege applies to',
    })
    return null
  }
  const grant = fields.grant
  if (!isFields(grant)) {
    faults.push(wrongType('/grant', 'an object'))
    return null
  }
  if (!('type' in grant)) {
    faults.push({ field: typeField, code: 'required', message: 'Name the type of the grant' })
    return null
  }
  if (typeof grant.type !== 'string') {
    faults.push(wrongType(typeField, 'a text'))
    return null
  }
  if (grant.type === 'repository-view') {
    grantFields(grant, ['type', 'format', 'repository'], faults)
    return {
      type: 'repository-view',
      format: format(grant, faults),
      repository: repository(grant, faults),
    }
  }
  if (grant.type === 'repository-content-selector') {
    grantFields(grant, ['type', 'repository', 'selector_id'], faults)
    return {
      type: 'repository-content-selector',
      repository: repository(grant, faults),
      selector_id: selector(grant, faults),
    }
  }
  faults.push(
    grant.type === 'admin'
      ? {
          field: typeField,
          code: 'not_creatable',
          message: 'The grant of everything is built in and cannot be created',
        }
      : {
          field: typeField,
          code: 'invalid',
          message: 'The type is repository-view or repository-content-selector',
        },
  )
  return null
}

/** `actions`: at least one, each once, in the order of the contract. */
function actionsOf(fields: Fields, faults: Fault[]): S['Action'][] {
  const field = '/actions'
  const required = { field, code: 'required', message: 'Name at least one action' }
  if (!('actions' in fields)) {
    faults.push(required)
    return []
  }
  const value = fields.actions
  if (!Array.isArray(value)) {
    faults.push(wrongType(field, 'a list of actions'))
    return []
  }
  if (value.length === 0) faults.push(required)
  const found: S['Action'][] = []
  value.forEach((item: unknown, index) => {
    const at = `${field}/${index}`
    const action = ACTIONS.find((a) => a === item)
    if (typeof item !== 'string') faults.push(wrongType(at, 'the name of an action'))
    else if (!action) {
      faults.push({
        field: at,
        code: 'invalid',
        message: 'The actions are browse, read, write and delete',
      })
    } else if (found.includes(action)) {
      faults.push({ field: at, code: 'duplicate', message: 'The action is named twice' })
    } else found.push(action)
  })
  return ACTIONS.filter((a) => found.includes(a))
}

export interface PrivilegeBody {
  name: string
  description: string
  grant: S['PrivilegeGrant']
  actions: S['Action'][]
}

/** `PrivilegeInput` of the contract. The selector of its grant must exist. */
export function parsePrivilegeInput(body: unknown): PrivilegeBody {
  const faults: Fault[] = []
  const fields = fieldsOf(body, ['name', 'description', 'grant', 'actions'], faults)
  const [name, description] = nameAndDescription(fields, faults)
  const grant = grantOf(fields, faults)
  const actions = actionsOf(fields, faults)
  finish(faults)
  // Unreachable without a grant: a missing or refused one is a fault, answered above.
  if (grant === null) throw invalidInput([])
  if (
    grant.type === 'repository-content-selector' &&
    !identity().selectors.some((s) => s.id === grant.selector_id)
  ) {
    throw refusal('/grant/selector_id', 'unknown', 'The content selector does not exist')
  }
  return { name, description, grant, actions }
}

const invalidQuery = (message: string): MockProblem =>
  new MockProblem(400, 'invalid_query', message)

/** A text of a query: 1 to 128 characters, as the contract bounds it. Absent filters nothing. */
export function queryText(url: URL, name: string): string | null {
  const value = url.searchParams.get(name)
  if (value === null) return null
  if (value === '' || chars(value) > 128 || CONTROL.test(value)) {
    throw invalidQuery(`${name} must have 1 to 128 characters`)
  }
  return value
}

/** A flag of a query: `true` or `false`, nothing else. Absent is `null`. */
export function queryFlag(url: URL, name: string): boolean | null {
  const value = url.searchParams.get(name)
  if (value === null) return null
  if (value !== 'true' && value !== 'false') throw invalidQuery(`${name} must be true or false`)
  return value === 'true'
}

/** `kind` of the privilege list. */
export function queryKind(url: URL): string | null {
  const value = url.searchParams.get('kind')
  if (value !== null && !KINDS.includes(value)) {
    throw invalidQuery('kind must be admin, repository-view or repository-content-selector')
  }
  return value
}

/** The id of a path. One that is no UUID is a malformed path, not a missing object. */
export function pathId(value: unknown): string {
  const id = String(value)
  if (!isUuid(id)) throw new MockProblem(400, 'invalid_path', 'The path has an invalid value')
  return id.toLowerCase()
}
