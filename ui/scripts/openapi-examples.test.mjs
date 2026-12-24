// @vitest-environment node
import { describe, expect, it } from 'vitest'
import {
  extractDeferred,
  extractOperations,
  extractServed,
  resolveRef,
} from './openapi-examples.mjs'

const spec = {
  security: [{ sessionCookie: [] }],
  paths: {
    '/api/v1/things': {
      get: {
        operationId: 'listThings',
        security: [{}, { sessionCookie: [] }],
        responses: {
          200: {
            content: { 'application/json': { schema: { $ref: '#/components/schemas/ThingPage' } } },
          },
          500: { $ref: '#/components/responses/Boom' },
        },
      },
      post: {
        operationId: 'createThing',
        responses: {
          201: {
            content: {
              'application/json': {
                examples: { first: { value: { id: 'new' } }, second: { value: { id: 'other' } } },
              },
            },
          },
        },
      },
    },
    '/api/v1/things/{id}': {
      parameters: [{ $ref: '#/components/parameters/IfMatch' }],
      delete: {
        operationId: 'deleteThing',
        parameters: [{ $ref: '#/components/parameters/IfMatchOptional' }],
        responses: { 204: { description: 'gone' } },
      },
      patch: { operationId: 'patchThing', responses: { 204: { description: 'changed' } } },
      get: {
        operationId: 'getThing',
        responses: {
          200: {
            content: {
              'application/json': { schema: { allOf: [{ $ref: '#/components/schemas/Thing' }] } },
            },
          },
        },
      },
      put: {
        operationId: 'noExample',
        responses: { 200: { content: { 'application/json': { schema: { type: 'object' } } } } },
      },
    },
    '/api/v1/login': {
      get: { operationId: 'startLogin', responses: { 302: { description: 'redirect' } } },
    },
  },
  components: {
    schemas: {
      ThingPage: { example: { items: [{ id: 1 }], next: null } },
      Thing: { example: { id: 1 } },
    },
    parameters: {
      IfMatch: { name: 'If-Match', in: 'header', required: true },
      IfMatchOptional: { name: 'If-Match', in: 'header' },
    },
    responses: { Boom: { description: 'x' } },
  },
}

describe('extractOperations', () => {
  const ops = extractOperations(spec)
  const byId = Object.fromEntries(ops.map((o) => [o.operationId, o]))

  it('takes the schema example of a referenced response schema', () => {
    expect(byId.listThings?.example).toEqual({ items: [{ id: 1 }], next: null })
    expect(byId.listThings?.status).toBe(200)
  })

  it('takes the first of several response examples', () => {
    expect(byId.createThing).toMatchObject({ status: 201, example: { id: 'new' } })
  })

  it('follows allOf to find an example', () => {
    expect(byId.getThing?.example).toEqual({ id: 1 })
  })

  it('keeps bodiless 204 answers and drops JSON answers without any example', () => {
    expect(byId.deleteThing).toMatchObject({ status: 204 })
    expect(byId.deleteThing).not.toHaveProperty('example')
    expect(byId.noExample).toBeUndefined()
  })

  it('records whether the contract allows anonymous callers', () => {
    expect(byId.listThings?.anonymous).toBe(true)
    expect(byId.createThing?.anonymous).toBe(false)
  })

  it('records where If-Match is required, optional or not declared', () => {
    expect(byId.patchThing?.ifMatch).toBe('required')
    // The parameter of the operation wins over the one of its path.
    expect(byId.deleteThing?.ifMatch).toBe('optional')
    expect(byId.createThing).not.toHaveProperty('ifMatch')
  })

  it('must_not_follow_a_reference_outside_the_document', () => {
    expect(() => resolveRef(spec, 'https://evil.example/schema.json')).toThrow()
    expect(() => resolveRef(spec, '#/components/schemas/Missing')).toThrow()
  })
})

describe('extractDeferred', () => {
  it('adds the method and path of the contract, in the order of the contract', () => {
    const list = {
      deferred: [
        { issue: 7, operations: ['noExample', 'createThing'] },
        { issue: 9, operations: ['deleteThing'] },
      ],
    }
    expect(extractDeferred(spec, list)).toEqual([
      { operationId: 'createThing', method: 'post', path: '/api/v1/things', issue: 7 },
      { operationId: 'noExample', method: 'put', path: '/api/v1/things/{id}', issue: 7 },
      { operationId: 'deleteThing', method: 'delete', path: '/api/v1/things/{id}', issue: 9 },
    ])
  })

  it('must_not_accept_an_unknown_or_repeated_operation_or_a_file_without_the_list', () => {
    const unknown = { deferred: [{ issue: 7, operations: ['gone'] }] }
    expect(() => extractDeferred(spec, unknown)).toThrow(/not in the contract: gone/)
    const twice = { deferred: [{ issue: 7, operations: ['getThing', 'getThing'] }] }
    expect(() => extractDeferred(spec, twice)).toThrow(/deferred twice: getThing/)
    expect(() => extractDeferred(spec, {})).toThrow(/deferred/)
  })
})

describe('extractServed', () => {
  it('lists every operation that is not deferred, with or without an example', () => {
    const list = { deferred: [{ issue: 7, operations: ['createThing', 'getThing', 'patchThing'] }] }
    expect(extractServed(spec, list)).toEqual([
      { operationId: 'listThings', method: 'get', path: '/api/v1/things' },
      { operationId: 'noExample', method: 'put', path: '/api/v1/things/{id}' },
      { operationId: 'deleteThing', method: 'delete', path: '/api/v1/things/{id}' },
      { operationId: 'startLogin', method: 'get', path: '/api/v1/login' },
    ])
    const mockable = extractOperations(spec).map((op) => op.operationId)
    expect(mockable).not.toContain('noExample')
    expect(mockable).not.toContain('startLogin')
  })
})
