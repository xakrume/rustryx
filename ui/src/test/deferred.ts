import { deferredOperations } from '@/mocks/contract'
import { DEFERRED_SWITCH } from '@/mocks/deferred-handler'

/**
 * Let the mock serve operations the node does not have yet, for the current test. Call it in
 * `beforeEach` (the setup clears sessionStorage after every test) and name exactly the operations
 * the file needs. An operation that left docs/openapi/deferred-operations.yaml is refused, so
 * the merge request that mounts it also removes it here.
 */
export function serveDeferred(...operationIds: string[]): void {
  const deferred = new Set(deferredOperations.map((op) => op.operationId))
  const stale = operationIds.filter((id) => !deferred.has(id))
  if (stale.length > 0) {
    throw new Error(`serveDeferred: not a deferred operation: ${stale.join(', ')}`)
  }
  window.sessionStorage.setItem(DEFERRED_SWITCH, operationIds.join(','))
}
