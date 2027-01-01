import { invalidInput, MockProblem } from '@/features/roles/mock-http'
import { ROLE_ID, type UserRecord } from '@/features/roles/mock-seed'
import { identity } from '@/features/roles/mock-store'

/**
 * The bodies of the user writes, checked the way the node checks them
 * (crates/rustryx-server/src/wiring/catalog/users/input.rs): a body that is no object is
 * refused, every other problem is a field error with a JSON pointer, and all problems of one
 * body are reported together. The codes are the node's; a page that reads one works on both.
 */
export interface Fault {
  field: string
  code: string
  message: string
}

export type Fields = Record<string, unknown>
export type Problem = readonly [code: string, message: string] | null

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
export const isUuid = (text: string): boolean => UUID.test(text)

/** A control character, as the node's `char::is_control` sees it. */
export const CONTROL = /\p{Cc}/u

export const chars = (text: string): number => [...text].length
const bytes = (text: string): number => new TextEncoder().encode(text).length

/** The fields of a body. One the contract does not have is a problem, never ignored. */
export function fieldsOf(body: unknown, known: readonly string[], faults: Fault[]): Fields {
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    throw new MockProblem(400, 'invalid_input', 'The body must be a JSON object')
  }
  for (const name of Object.keys(body)) {
    if (!known.includes(name)) {
      faults.push({ field: `/${name}`, code: 'unknown_field', message: 'There is no such field' })
    }
  }
  return body as Fields
}

export const wrongType = (field: string, expected: string): Fault => ({
  field,
  code: 'invalid_type',
  message: `Expected ${expected}`,
})

export function finish(faults: readonly Fault[]): void {
  if (faults.length > 0) throw invalidInput(faults)
}

function usernameProblem(name: string): Problem {
  if (name === '') return ['required', 'Enter a username']
  if (chars(name) > 128) return ['too_long', 'The username may have at most 128 characters']
  if (!/^[A-Za-z0-9][A-Za-z0-9._@-]*$/.test(name)) {
    return [
      'invalid_characters',
      'The username starts with a letter or a digit and may hold letters, digits and . _ @ -',
    ]
  }
  return null
}

function displayNameProblem(name: string): Problem {
  if (chars(name) > 256) return ['too_long', 'The display name may have at most 256 characters']
  if (CONTROL.test(name)) {
    return ['invalid_characters', 'The display name must not hold control characters']
  }
  return null
}

function isAddress(text: string): boolean {
  const at = text.lastIndexOf('@')
  if (at < 0) return false
  const local = text.slice(0, at)
  const labels = text.slice(at + 1).split('.')
  const label = (l: string) => /^[\p{L}\p{N}-]+$/u.test(l) && !l.startsWith('-') && !l.endsWith('-')
  return (
    local !== '' &&
    bytes(local) <= 64 &&
    !/[\s@]/.test(local) &&
    !CONTROL.test(local) &&
    labels.every(label)
  )
}

function emailProblem(address: string): Problem {
  if (chars(address) > 320) {
    return ['too_long', 'The e-mail address may have at most 320 characters']
  }
  if (!isAddress(address)) return ['invalid_format', 'Enter an e-mail address like name@host']
  return null
}

/** A text field under its rule: the text, or undefined with a problem noted. */
export function checked(
  value: unknown,
  field: string,
  problemOf: (text: string) => Problem,
  faults: Fault[],
): string | undefined {
  if (typeof value !== 'string') {
    faults.push(wrongType(field, 'a text'))
    return undefined
  }
  const problem = problemOf(value)
  if (problem) {
    faults.push({ field, code: problem[0], message: problem[1] })
    return undefined
  }
  return value
}

/** The rules of a password change, in the order the node applies them. */
function passwordProblem(password: string): Problem {
  if (password.trim() === '') return ['blank', 'The password must not be blank']
  if (bytes(password) > 1024) {
    return ['too_long', 'The password must not be longer than 1024 bytes']
  }
  if (chars(password) < 12) return ['too_short', 'The password must have at least 12 characters']
  if (password.startsWith('ryx_')) {
    return ['reserved_prefix', 'A password must not start with ryx_, the prefix of API tokens']
  }
  return null
}

function password(fields: Fields, faults: Fault[]): string {
  const field = '/password'
  if (!('password' in fields)) {
    faults.push({ field, code: 'required', message: 'Enter a password' })
    return ''
  }
  return checked(fields.password, field, passwordProblem, faults) ?? ''
}

/** `role_ids`: at most 64 role ids, each once. */
function roleIds(value: unknown, faults: Fault[]): string[] {
  const field = '/role_ids'
  if (!Array.isArray(value)) {
    faults.push(wrongType(field, 'a list of role ids'))
    return []
  }
  if (value.length > 64) {
    faults.push({ field, code: 'too_many', message: 'A user may have at most 64 manual roles' })
    return []
  }
  const ids: string[] = []
  value.forEach((item: unknown, index) => {
    if (typeof item !== 'string' || !isUuid(item)) {
      faults.push(wrongType(`${field}/${index}`, 'a role id'))
    } else if (!ids.includes(item.toLowerCase())) {
      ids.push(item.toLowerCase())
    }
  })
  return ids
}

/**
 * The roles an administrator may put on an account by hand: every one exists, `nx-anonymous`
 * is nobody's, and `nx-admin` of an external account comes from its admin groups only.
 */
export function assignable(ids: readonly string[], source: UserRecord['source']): void {
  const refuse = (code: string, message: string): never => {
    throw invalidInput([{ field: '/role_ids', code, message }])
  }
  if (ids.some((id) => !identity().roles.some((r) => r.id === id))) {
    refuse('unknown', 'A role does not exist')
  }
  if (ids.includes(ROLE_ID.anonymous)) {
    refuse('not_assignable', 'nx-anonymous cannot be assigned to a user')
  }
  if (ids.includes(ROLE_ID.admin) && source !== 'local') {
    refuse(
      'not_assignable',
      'nx-admin can be granted to local accounts only. External accounts get it from the admin groups.',
    )
  }
}

export interface NewAccount {
  username: string
  displayName: string | null
  email: string | null
  password: string
  roleIds: string[]
}

/** `UserCreate` of the contract. */
export function parseNewAccount(body: unknown): NewAccount {
  const faults: Fault[] = []
  const fields = fieldsOf(
    body,
    ['username', 'display_name', 'email', 'password', 'role_ids'],
    faults,
  )
  let username = ''
  if ('username' in fields) {
    username = checked(fields.username, '/username', usernameProblem, faults) ?? ''
  } else {
    faults.push({ field: '/username', code: 'required', message: 'Enter a username' })
  }
  const displayName =
    'display_name' in fields
      ? checked(fields.display_name, '/display_name', displayNameProblem, faults)
      : undefined
  const email =
    'email' in fields ? checked(fields.email, '/email', emailProblem, faults) : undefined
  const secret = password(fields, faults)
  const ids = 'role_ids' in fields ? roleIds(fields.role_ids, faults) : []
  finish(faults)
  return {
    username,
    displayName: displayName === undefined || displayName === '' ? null : displayName,
    email: email ?? null,
    password: secret,
    roleIds: ids,
  }
}

/** What a merge patch says about a text: `undefined` keeps it, `null` clears it. */
type Text = string | null | undefined

export interface ProfilePatch {
  displayName: Text
  email: Text
  enabled: boolean | undefined
  /** A field of the profile is in the patch, whatever its value. */
  namesProfile: boolean
}

/** `UserPatch` of the contract: an empty display name clears it, as `null` does. */
export function parseProfilePatch(body: unknown): ProfilePatch {
  const faults: Fault[] = []
  const fields = fieldsOf(body, ['display_name', 'email', 'enabled'], faults)
  const text = (name: string, problemOf: (text: string) => Problem): Text => {
    if (!(name in fields)) return undefined
    if (fields[name] === null) return null
    return checked(fields[name], `/${name}`, problemOf, faults)
  }
  const displayName = text('display_name', displayNameProblem)
  const email = text('email', emailProblem)
  if ('enabled' in fields && typeof fields.enabled !== 'boolean') {
    faults.push(wrongType('/enabled', 'true or false'))
  }
  finish(faults)
  return {
    displayName: displayName === '' ? null : displayName,
    email,
    enabled: fields.enabled as boolean | undefined,
    namesProfile: 'display_name' in fields || 'email' in fields,
  }
}

/** `UserRolesRequest` of the contract. */
export function parseRoleIds(body: unknown): string[] {
  const faults: Fault[] = []
  const fields = fieldsOf(body, ['role_ids'], faults)
  let ids: string[] = []
  if ('role_ids' in fields) {
    ids = roleIds(fields.role_ids, faults)
  } else {
    faults.push({
      field: '/role_ids',
      code: 'required',
      message: 'Send the complete list of roles',
    })
  }
  finish(faults)
  return ids
}

/** `PasswordResetRequest` of the contract. */
export function parseNewPassword(body: unknown): string {
  const faults: Fault[] = []
  const secret = password(fieldsOf(body, ['password'], faults), faults)
  finish(faults)
  return secret
}
