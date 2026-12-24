import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http } from 'msw'
import { beforeEach, describe, expect, it } from 'vitest'
import { resetIdentity } from '@/features/roles/mock-store'
import { serveDeferred } from '@/test/deferred'
import { renderApp } from '@/test/utils'
import '@/features/roles/test-timeouts'

/**
 * A detail page shows a generic heading while its object loads and a different heading element
 * once it arrived. The answer is held back until `release()`, so both states are certain to render.
 */
async function openBobWhileLoading() {
  let release = () => {}
  const answered = new Promise<void>((resolve) => {
    release = resolve
  })
  const user = userEvent.setup()
  renderApp('/admin/users', {
    user: 'admin',
    overrides: [
      http.get('/api/v1/users/:id', async () => {
        await answered
        // No response: the request goes on to the normal mock handler.
        return undefined
      }),
    ],
  })
  const main = within(await screen.findByRole('main'))
  await user.click(await main.findByRole('link', { name: 'bob' }))
  const loading = await screen.findByRole('heading', { level: 1, name: 'User' })
  await waitFor(() => expect(loading).toHaveFocus())
  return { release }
}

beforeEach(() => {
  resetIdentity()
  serveDeferred('getUser', 'listApiTokens')
})

describe('focus after navigation to a page that is still loading', () => {
  it('hands focus to the heading that replaces the one shown while loading', async () => {
    const { release } = await openBobWhileLoading()
    release()
    const heading = await screen.findByRole('heading', { level: 1, name: 'bob' })
    await waitFor(() => expect(heading).toHaveFocus())
  })

  it('must_not_take_focus_back_from_a_control_the_user_moved_to_while_loading', async () => {
    const { release } = await openBobWhileLoading()
    const nav = screen.getByRole('navigation', { name: 'Main navigation' })
    const home = within(nav).getByRole('link', { name: 'Home' })
    home.focus()
    release()
    await screen.findByRole('heading', { level: 1, name: 'bob' })
    await new Promise((resolve) => setTimeout(resolve, 50))
    expect(home).toHaveFocus()
  })
})

describe('focus the user moved while the next page was loading', () => {
  it('must_not_take_focus_from_a_control_used_before_the_next_page_was_ready', async () => {
    const { router } = renderApp('/', { user: 'admin' })
    await screen.findByRole('heading', { level: 1, name: 'Home' })
    const account = screen.getByRole('button', { name: /^Account menu/ })
    // The earliest moment after the navigation began, so the page cannot be ready yet.
    const unsubscribe = router.subscribe('onBeforeNavigate', () => {
      fireEvent.pointerDown(document.body)
      account.focus()
    })
    const nav = screen.getByRole('navigation', { name: 'Main navigation' })
    fireEvent.click(within(nav).getByRole('link', { name: 'Search' }))
    expect(await screen.findByText('Navigated to Search')).toBeInTheDocument()
    unsubscribe()
    expect(account).toHaveFocus()
  })
})
