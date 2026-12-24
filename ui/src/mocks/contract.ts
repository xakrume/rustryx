import operationsFile from './generated/operations.json'

/** An operation of the OpenAPI contract the mock can answer from the contract alone. */
export interface ContractOperation {
  operationId: string
  method: 'get' | 'post' | 'put' | 'patch' | 'delete'
  path: string
  status: number
  anonymous: boolean
  /** What the contract says about the `If-Match` header; absent when it does not declare it. */
  ifMatch?: 'required' | 'optional'
  example?: unknown
}

/** An operation of the contract that the node does not serve yet, and the issue that mounts it. */
export interface DeferredOperation {
  operationId: string
  method: ContractOperation['method']
  path: string
  issue: number
}

interface ContractFile {
  operations: readonly ContractOperation[]
  deferred: readonly DeferredOperation[]
}

// Typed by hand: the type TypeScript infers from the file is a union of every example in it.
const contract = operationsFile as unknown as ContractFile

/** Every operation with a mockable answer, deferred ones included, in the order of the contract. */
export const operations = contract.operations

/** docs/openapi/deferred-operations.yaml, in the order of the contract. */
export const deferredOperations = contract.deferred

/** `/roles/{role_id}` as MSW spells it: `/roles/:role_id`. */
export function mswPath(path: string): string {
  return path.replace(/\{(\w+)\}/g, ':$1')
}
