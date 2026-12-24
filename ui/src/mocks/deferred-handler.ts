import { http, type HttpHandler } from 'msw'
import { requireSession } from './auth-guard'
import {
  deferredOperations,
  operations,
  type ContractOperation,
  type DeferredOperation,
} from './contract'
import { problem } from './problem'
import { readSession } from './session'

/**
 * `sessionStorage['ryx-mock-deferred']` serves operations the node does not have yet: a comma
 * separated list of operationIds, or `*` for all of them. Off by default, so a page that works
 * against the mock works against a node too. Tests set it with `serveDeferred` (src/test).
 */
export const DEFERRED_SWITCH = 'ryx-mock-deferred'

function isSwitchedOn(operationId: string): boolean {
  try {
    const raw = window.sessionStorage.getItem(DEFERRED_SWITCH) ?? ''
    const names = raw.split(',').map((name) => name.trim())
    return names.includes('*') || names.includes(operationId)
  } catch {
    // Storage blocked: the switch then stays off.
    return false
  }
}

const isParameter = (segment: string): boolean => segment.startsWith('{')
const parameterCount = (path: string): number => path.split('/').filter(isParameter).length
/** Two paths that differ only in parameter names are one route of the node. */
const routeOf = (path: string): string => path.replace(/\{[^}]+\}/g, '{}')

function matches(path: string, pathname: string): boolean {
  const wanted = path.split('/')
  const given = pathname.split('/')
  return (
    wanted.length === given.length &&
    wanted.every((segment, i) => isParameter(segment) || segment === given[i])
  )
}

/**
 * The `Allow` header of a path the node serves with other methods, or null when it serves none.
 * axum writes the methods without spaces and lists HEAD next to GET; OPTIONS is not in it.
 */
function allowedMethods(path: string, served: readonly ContractOperation[]): string | null {
  const methods = served
    .filter((op) => routeOf(op.path) === routeOf(path))
    .flatMap((op) => (op.method === 'get' ? ['GET', 'HEAD'] : [op.method.toUpperCase()]))
  return methods.length === 0 ? null : methods.join(',')
}

/**
 * What the node answers today. An unknown path reaches the fallback of the router, outside
 * authentication: 404 even without a session. A known path with another method is a 405 from
 * inside the authentication layer, which lets an anonymous request through but refuses a live
 * session without its CSRF token first.
 */
function nodeAnswer(request: Request, allow: string | null): Response {
  const headers = { 'Cache-Control': 'no-store' }
  if (allow === null) return problem(404, 'route_not_found', 'No such resource', { headers })
  if (readSession() !== null) {
    const guard = requireSession(request)
    if (guard instanceof Response) return guard
  }
  return problem(405, 'method_not_allowed', 'Method not allowed for this resource', {
    headers: { ...headers, Allow: allow },
  })
}

/**
 * Refuses the deferred operations like the node. It comes FIRST in the handler list, because most
 * of them also have a hand written mock; one the switch names is not matched, so MSW goes on to
 * that mock. A single handler, not one per operation: MSW tries every handler before the one
 * that answers, on every request.
 */
export function deferredHandler(
  deferred: readonly DeferredOperation[] = deferredOperations,
  known: readonly ContractOperation[] = operations,
): HttpHandler {
  const ids = new Set(deferred.map((op) => op.operationId))
  const served = known.filter((op) => !ids.has(op.operationId))
  // `/selectors/language` also matches `/selectors/{id}`: the literal path wins, as on the node.
  const ordered = [...deferred].sort((a, b) => parameterCount(a.path) - parameterCount(b.path))
  const find = (request: Request): DeferredOperation | undefined => {
    const method = request.method.toLowerCase()
    const { pathname } = new URL(request.url)
    return ordered.find((op) => op.method === method && matches(op.path, pathname))
  }
  return http.all(
    ({ request }) => {
      const target = find(request)
      return target !== undefined && !isSwitchedOn(target.operationId)
    },
    ({ request }) => {
      const target = find(request)
      return target && nodeAnswer(request, allowedMethods(target.path, served))
    },
  )
}
