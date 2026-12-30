import { configure, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { renderApp } from '@/test/utils'

// The first renders of a file are slow when many test files run at once.
configure({ asyncUtilTimeout: 10_000 })

/**
 * The mock without `serveDeferred`: a page whose operations the node does not serve yet must show
 * its error state, as it does against a node. The merge request that mounts the operations of one
 * of these pages (docs/openapi/deferred-operations.yaml) removes its test here.
 */
describe('pages of deferred operations', () => {
  it('must_not_open_a_privilege_the_node_can_only_list', async () => {
    const user = userEvent.setup()
    renderApp('/admin/privileges', { user: 'admin' })
    await user.click(await screen.findByRole('button', { name: 'View privilege nx-all' }))
    const dialog = await screen.findByRole('dialog')
    expect(await within(dialog).findByText('route_not_found')).toBeInTheDocument()
  })
})
