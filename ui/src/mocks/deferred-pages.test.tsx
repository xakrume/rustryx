import { configure, screen, waitFor } from '@testing-library/react'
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
  it('must_not_change_an_anonymous_flag_the_node_cannot_change', async () => {
    const user = userEvent.setup()
    renderApp('/admin/anonymous', { user: 'admin' })
    const flag = { name: 'Allow anonymous access to docker-group' }
    await user.click(await screen.findByRole('switch', flag))
    expect(await screen.findByText('The repository flags could not be changed')).toBeInTheDocument()
    expect(screen.getByText('route_not_found')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole('switch', flag)).toBeChecked())
  })
})
