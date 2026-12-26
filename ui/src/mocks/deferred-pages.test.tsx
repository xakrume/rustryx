import { configure, screen, waitFor, within } from '@testing-library/react'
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
  it('must_not_list_api_tokens_the_node_cannot_list', async () => {
    renderApp('/admin/tokens', { user: 'admin' })
    expect(await screen.findByText('The list could not be loaded')).toBeInTheDocument()
    // POST /api/v1/api-tokens is served (TEN-04); GET of the same path is still deferred (#61).
    expect(screen.getByText('method_not_allowed')).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'alice' })).not.toBeInTheDocument()
  })

  it('must_not_open_a_privilege_the_node_can_only_list', async () => {
    const user = userEvent.setup()
    renderApp('/admin/privileges', { user: 'admin' })
    await user.click(await screen.findByRole('button', { name: 'View privilege nx-all' }))
    const dialog = await screen.findByRole('dialog')
    expect(await within(dialog).findByText('route_not_found')).toBeInTheDocument()
  })

  it('must_not_switch_a_repository_offline_when_the_node_cannot_change_it', async () => {
    const user = userEvent.setup()
    renderApp('/repositories/npm-releases', { user: 'admin' })
    await user.click(await screen.findByRole('switch', { name: 'Online' }))
    expect(await screen.findByText('method_not_allowed')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole('switch', { name: 'Online' })).toBeChecked())
  })
})
