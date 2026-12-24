// Pulls one success response example per operation out of a parsed OpenAPI document, and splits
// its operations into served and not served yet by the deferred list next to it.
// Pure (no I/O) so it is unit tested. The mock server (src/mocks) answers every operation
// that has an example with it, so the UI runs end to end with no backend.

const METHODS = ['get', 'post', 'put', 'patch', 'delete']

/** Resolve a local `#/...` reference. Throws on anything else: the contract has none. */
export function resolveRef(spec, ref) {
  if (!ref.startsWith('#/')) throw new Error(`unsupported $ref: ${ref}`)
  let node = spec
  for (const part of ref.slice(2).split('/')) {
    node = node?.[part.replace(/~1/g, '/').replace(/~0/g, '~')]
  }
  if (node === undefined) throw new Error(`dangling $ref: ${ref}`)
  return node
}

function deref(spec, node, depth = 0) {
  if (node && typeof node === 'object' && typeof node.$ref === 'string') {
    if (depth > 16) throw new Error(`$ref chain too deep at ${node.$ref}`)
    return deref(spec, resolveRef(spec, node.$ref), depth + 1)
  }
  return node
}

/** The example of a schema: its own `example`, or the one of the first allOf member. */
function schemaExample(spec, schema, depth = 0) {
  const s = deref(spec, schema)
  if (!s || typeof s !== 'object' || depth > 8) return undefined
  if (s.example !== undefined) return s.example
  if (Array.isArray(s.allOf)) {
    for (const part of s.allOf) {
      const ex = schemaExample(spec, part, depth + 1)
      if (ex !== undefined) return ex
    }
  }
  return undefined
}

function responseExample(spec, response) {
  const content = deref(spec, response)?.content?.['application/json']
  if (!content) return undefined
  if (content.example !== undefined) return content.example
  if (content.examples && typeof content.examples === 'object') {
    const first = Object.values(content.examples)[0]
    const resolved = deref(spec, first)
    if (resolved?.value !== undefined) return resolved.value
  }
  return schemaExample(spec, content.schema)
}

/** Does the operation work without credentials? Mirrors how the contract spells it. */
function allowsAnonymous(spec, op) {
  const security = op.security ?? spec.security ?? []
  return security.length === 0 || security.some((req) => Object.keys(req).length === 0)
}

/**
 * Whether the operation takes the `If-Match` header: 'required', 'optional', or undefined when
 * the contract does not declare it. A parameter of the operation overrides one of the path.
 */
function ifMatchRule(spec, item, op) {
  const declared = [...(op.parameters ?? []), ...(item.parameters ?? [])]
    .map((parameter) => deref(spec, parameter))
    .find((p) => p.in === 'header' && p.name.toLowerCase() === 'if-match')
  if (declared === undefined) return undefined
  return declared.required === true ? 'required' : 'optional'
}

/**
 * One entry per operation that has a 2xx response: { operationId, method, path, status,
 * anonymous, ifMatch, example }. `ifMatch` is omitted when the contract does not declare the
 * header. `example` is omitted for bodiless answers (204) and operations whose response
 * schema carries no example. Order follows the document, so regeneration is stable.
 */
export function extractOperations(spec) {
  const out = []
  for (const [path, item] of Object.entries(spec.paths ?? {})) {
    for (const method of METHODS) {
      const op = item[method]
      if (!op?.operationId) continue
      const statuses = Object.keys(op.responses ?? {})
        .filter((s) => /^2\d\d$/.test(s))
        .sort()
      const status = statuses[0]
      if (!status) continue
      const example = responseExample(spec, op.responses[status])
      const entry = {
        operationId: op.operationId,
        method,
        path,
        status: Number(status),
        // The mock answers 401 for a call without a session unless the contract allows anonymous
        // callers: an empty requirement (`{}`) in `security`, or `security: []`.
        anonymous: allowsAnonymous(spec, op),
      }
      const ifMatch = ifMatchRule(spec, item, op)
      if (ifMatch !== undefined) entry.ifMatch = ifMatch
      if (example !== undefined) entry.example = example
      // A JSON answer without an example is not mockable; a bodiless answer is.
      if (example === undefined && status !== '204') {
        const hasJson = Boolean(deref(spec, op.responses[status])?.content?.['application/json'])
        if (hasJson) continue
      }
      out.push(entry)
    }
  }
  return out
}

/** operationId to issue, from the parsed deferred list. Throws on a list it cannot trust. */
function deferredIssues(list) {
  if (!Array.isArray(list?.deferred)) throw new Error('the deferred list has no `deferred` array')
  const issues = new Map()
  for (const { issue, operations } of list.deferred) {
    for (const id of operations) {
      if (issues.has(id)) throw new Error(`deferred twice: ${id}`)
      issues.set(id, issue)
    }
  }
  return issues
}

/** Every operation of the contract as { operationId, method, path }, in the order of the contract. */
function contractRoutes(spec) {
  return Object.entries(spec.paths ?? {}).flatMap(([path, item]) =>
    METHODS.filter((method) => item[method]?.operationId).map((method) => ({
      operationId: item[method].operationId,
      method,
      path,
    })),
  )
}

/**
 * The operations the node serves: those the deferred list does not name, as
 * { operationId, method, path }. Unlike `extractOperations` it also has the ones without a
 * response example (a redirect, for instance), because the node routes them all the same.
 */
export function extractServed(spec, list) {
  const issues = deferredIssues(list)
  return contractRoutes(spec).filter((route) => !issues.has(route.operationId))
}

/**
 * The operations of docs/openapi/deferred-operations.yaml with the method and path the contract
 * gives them: { operationId, method, path, issue }. Order follows the contract, not the list, so
 * moving an entry between groups changes only its issue. An id the contract does not have throws.
 */
export function extractDeferred(spec, list) {
  const issues = deferredIssues(list)
  const out = contractRoutes(spec)
    .filter((route) => issues.has(route.operationId))
    .map((route) => ({ ...route, issue: issues.get(route.operationId) }))
  const found = new Set(out.map((op) => op.operationId))
  const unknown = [...issues.keys()].filter((id) => !found.has(id))
  if (unknown.length > 0) throw new Error(`deferred but not in the contract: ${unknown.join(', ')}`)
  return out
}
