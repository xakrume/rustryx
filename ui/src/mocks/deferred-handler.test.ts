import { beforeEach, describe, expect, it } from 'vitest'
import { server } from '@/test/server'
import { operations, type ContractOperation, type DeferredOperation } from './contract'
import { DEFERRED_SWITCH, deferredHandler } from './deferred-handler'
import { generatedHandlers } from './generated-handlers'
import { startSession } from './session'

// A small contract of its own, so these tests do not change when an operation leaves the list.
const known = (
  operationId: string,
  method: ContractOperation['method'],
  path: string,
): ContractOperation => ({
  operationId,
  method,
  path,
  status: 200,
  anonymous: true,
  example: { from: operationId },
})

const KNOWN = [
  known('listThings', 'get', '/api/v1/things'),
  known('createThing', 'post', '/api/v1/things'),
  known('getThing', 'get', '/api/v1/things/{thing_id}'),
  known('patchThing', 'patch', '/api/v1/things/{thing_id}'),
  known('deleteThing', 'delete', '/api/v1/things/{id}'),
  known('getWidget', 'get', '/api/v1/widgets/{widget_id}'),
  known('getWidgetHelp', 'get', '/api/v1/widgets/help'),
]
const isDeferred = (op: ContractOperation): boolean =>
  ['createThing', 'deleteThing', 'getWidget', 'getWidgetHelp'].includes(op.operationId)
const SERVED = KNOWN.filter((op) => !isDeferred(op))
const DEFERRED: DeferredOperation[] = KNOWN.filter(isDeferred).map(
  ({ operationId, method, path }) => ({ operationId, method, path, issue: 1 }),
)

interface Body {
  from?: string
  error?: { code: string; message: string; request_id: string }
}

async function send(method: string, path: string, headers: Record<string, string> = {}) {
  const response = await fetch(`http://localhost:3000/api/v1${path}`, { method, headers })
  return {
    status: response.status,
    headers: response.headers,
    body: (await response.json()) as Body,
  }
}

beforeEach(() => {
  server.use(deferredHandler(DEFERRED, SERVED), ...generatedHandlers(KNOWN))
})

describe('deferred operations in the mock', () => {
  it('answers 404 route_not_found like the node, even without a session', async () => {
    const { status, headers, body } = await send('GET', '/widgets/1')
    expect(status).toBe(404)
    expect(body.error).toMatchObject({ code: 'route_not_found', message: 'No such resource' })
    expect(headers.get('x-request-id')).toBe(body.error?.request_id)
    expect(headers.get('cache-control')).toBe('no-store')
    expect(headers.has('allow')).toBe(false)
  })

  it('answers 405 with the served methods when the path has another method', async () => {
    const create = await send('POST', '/things')
    expect(create.status).toBe(405)
    expect(create.body.error).toMatchObject({
      code: 'method_not_allowed',
      message: 'Method not allowed for this resource',
    })
    expect(create.headers.get('allow')).toBe('GET,HEAD')
    expect(create.headers.get('cache-control')).toBe('no-store')
    // The parameter has another name there; it is the same route all the same.
    expect((await send('DELETE', '/things/1')).headers.get('allow')).toBe('GET,HEAD,PATCH')
  })

  it('answers 405 when the only served operation of the path has no example', async () => {
    // The generated contract on purpose: a redirect has no JSON answer to mock, yet it is served.
    expect(operations.map((op) => op.operationId)).not.toContain('startOidcLogin')
    const path = '/api/v1/auth/oidc/login'
    server.use(deferredHandler([{ operationId: 'probe', method: 'post', path, issue: 1 }]))
    const { status, headers } = await send('POST', '/auth/oidc/login')
    expect(status).toBe(405)
    expect(headers.get('allow')).toBe('GET,HEAD')
  })

  it('refuses a session without its CSRF token before the 405', async () => {
    const { csrf } = startSession('admin')
    const forged = await send('POST', '/things')
    expect(forged.status).toBe(403)
    expect(forged.body.error?.code).toBe('csrf_rejected')
    expect((await send('POST', '/things', { 'X-CSRF-Token': csrf })).status).toBe(405)
  })

  it('leaves the operations the node serves alone', async () => {
    expect((await send('GET', '/things')).body.from).toBe('listThings')
    expect((await send('GET', '/things/1')).body.from).toBe('getThing')
  })

  it('serves only the operations the switch names, and all of them for an asterisk', async () => {
    window.sessionStorage.setItem(DEFERRED_SWITCH, 'createThing, getWidget')
    expect((await send('POST', '/things')).body.from).toBe('createThing')
    expect((await send('GET', '/widgets/1')).body.from).toBe('getWidget')
    expect((await send('DELETE', '/things/1')).status).toBe(405)
    // `/widgets/help` also matches the path of getWidget, but it is another operation.
    expect((await send('GET', '/widgets/help')).status).toBe(404)
    window.sessionStorage.setItem(DEFERRED_SWITCH, 'getWidgetHelp')
    expect((await send('GET', '/widgets/help')).status).toBe(200)
    expect((await send('GET', '/widgets/1')).status).toBe(404)
    window.sessionStorage.setItem(DEFERRED_SWITCH, '*')
    expect((await send('DELETE', '/things/1')).body.from).toBe('deleteThing')
  })
})
