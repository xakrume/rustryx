import { beforeEach, describe, expect, it } from 'vitest'
import { server } from '@/test/server'
import type { ContractOperation } from './contract'
import { generatedHandlers } from './generated-handlers'

const operation = (
  method: ContractOperation['method'],
  ifMatch?: ContractOperation['ifMatch'],
): ContractOperation => ({
  operationId: `${method}Thing`,
  method,
  path: '/api/v1/things/{thing_id}',
  status: 204,
  anonymous: true,
  ifMatch,
})

async function statusOf(method: string, ifMatch?: string): Promise<number> {
  const response = await fetch('http://localhost:3000/api/v1/things/1', {
    method,
    headers: ifMatch === undefined ? {} : { 'If-Match': ifMatch },
  })
  return response.status
}

beforeEach(() => {
  server.use(
    ...generatedHandlers([
      operation('patch', 'required'),
      operation('delete', 'optional'),
      operation('put'),
    ]),
  )
})

describe('If-Match in the generated mock', () => {
  it('is demanded and compared where the contract requires it', async () => {
    expect(await statusOf('PATCH')).toBe(428)
    expect(await statusOf('PATCH', '"stale"')).toBe(412)
    expect(await statusOf('PATCH', '"current"')).toBe(204)
  })

  it('is compared but never demanded where it is optional', async () => {
    expect(await statusOf('DELETE')).toBe(204)
    expect(await statusOf('DELETE', '"stale"')).toBe(412)
    expect(await statusOf('DELETE', '"current"')).toBe(204)
  })

  it('must_not_matter_where_the_contract_does_not_declare_it', async () => {
    expect(await statusOf('PUT')).toBe(204)
    expect(await statusOf('PUT', '"stale"')).toBe(204)
  })
})
