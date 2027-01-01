import { configure, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { expectNoA11yViolations, renderApp } from '@/test/utils'
import { server } from '@/test/server'
import { ABANDONED_RUN, answer, FAILED_RUN, FOR_A_DEVELOPER, UNAVAILABLE } from './summary-fixture'

// The first renders of a file are slow when many test files run at once.
configure({ asyncUtilTimeout: 10_000 })

describe('dashboard', () => {
  it('falls back to counts instead of showing cached sizes after an inventory failure', async () => {
    renderApp('/', { user: 'admin' })
    const received = await screen.findByText(/Repository list received/)
    const refresh = screen.getByRole('button', { name: 'Refresh overview' })
    await waitFor(() => expect(refresh).toBeEnabled())
    server.use(http.get('/api/v1/repositories', () => HttpResponse.error()))
    await userEvent.setup().click(refresh)
    expect(await screen.findByText(/Storage sizes are unavailable/)).toBeInTheDocument()
    expect(received).not.toBeInTheDocument()
    expect(screen.getByRole('link', { name: /^Maven/ })).toBeInTheDocument()
  })

  it('keeps the last summary visible on refresh failure and clears the warning on recovery', async () => {
    const user = userEvent.setup()
    renderApp('/', { user: 'admin' })
    const refresh = await screen.findByRole('button', { name: 'Refresh overview' })
    await waitFor(() => expect(refresh).toBeEnabled())
    server.use(http.get('/api/v1/dashboard/summary', () => HttpResponse.error(), { once: true }))
    await user.click(refresh)
    const warning = await screen.findByText(/Refresh failed/)
    expect(screen.getByText(/Summary received/)).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Content by format' })).toBeInTheDocument()
    await waitFor(() => expect(refresh).toBeEnabled())
    await user.click(refresh)
    await waitFor(() => expect(warning).not.toBeInTheDocument())
  })

  it('shows an anonymous visitor the public repositories only, and says so', async () => {
    renderApp('/')
    expect(await screen.findByText(/You see public repositories only/)).toBeInTheDocument()
    const main = within(screen.getByRole('main'))
    expect(await main.findByRole('heading', { name: 'Content by format' })).toBeInTheDocument()
    expect(main.queryByRole('heading', { name: 'Blob stores' })).not.toBeInTheDocument()
    expect(main.queryByRole('heading', { name: 'Recent activity' })).not.toBeInTheDocument()
    expect(main.queryByRole('region', { name: 'Shortcuts' })).not.toBeInTheDocument()
  })

  it('shows an administrator storage, setup steps and recent activity', async () => {
    renderApp('/', { user: 'admin' })
    const main = within(await screen.findByRole('main'))
    expect(await main.findByRole('heading', { name: 'Blob stores' })).toBeInTheDocument()
    expect(main.getByText('Degraded')).toBeInTheDocument()
    expect(main.getByRole('link', { name: 'Manage' })).toHaveAttribute('href', '/admin/blob-stores')
    expect(main.getByText('3 of 4 done')).toBeInTheDocument()
    expect(main.getByRole('link', { name: 'Create an access token' })).toHaveAttribute(
      'href',
      '/me/tokens',
    )
    const shortcuts = within(main.getByRole('region', { name: 'Shortcuts' }))
    expect(shortcuts.getAllByRole('heading', { level: 3 }).map((h) => h.textContent)).toEqual([
      'Find',
      'Publish',
      'Run',
    ])
    expect(shortcuts.getByRole('link', { name: 'Routing rules' })).toHaveAttribute(
      'href',
      '/admin/routing-rules',
    )
    expect(main.getByRole('heading', { name: 'Recent activity' })).toBeInTheDocument()
    expect(main.getByText('role.update')).toBeInTheDocument()
  })

  it('shows the error with its code and request id and a retry when the overview fails', async () => {
    renderApp('/', {
      user: 'admin',
      overrides: [
        http.get('/api/v1/dashboard/summary', () =>
          HttpResponse.json(
            {
              error: {
                code: 'store_unavailable',
                message: 'The database is not reachable',
                request_id: 'req-db',
              },
            },
            { status: 503, headers: { 'X-Request-Id': 'req-db' } },
          ),
        ),
      ],
    })
    expect(await screen.findByText('The overview could not be loaded')).toBeInTheDocument()
    expect(screen.getByText('store_unavailable')).toBeInTheDocument()
    expect(screen.getByText('req-db')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Retry/ })).toBeInTheDocument()
  })

  it('offers the actions the caller may take and links the counts to the filtered list', async () => {
    const { router } = renderApp('/', { user: 'admin' })
    const main = within(await screen.findByRole('main'))
    expect(await main.findByRole('link', { name: 'Create repository' })).toHaveAttribute(
      'href',
      '/repositories/new',
    )
    expect(main.getByRole('link', { name: 'Upload' })).toBeInTheDocument()
    expect(main.getByRole('link', { name: 'Create a token' })).toHaveAttribute('href', '/me/tokens')
    expect(await main.findByRole('link', { name: 'View audit log' })).toHaveAttribute(
      'href',
      '/admin/audit',
    )
    await userEvent.setup().click(await main.findByRole('link', { name: /^Maven/ }))
    await waitFor(() => expect(router.state.location.search).toMatchObject({ format: 'maven2' }))
  })

  it('must_not_offer_creating_repositories_to_a_developer', async () => {
    renderApp('/', { user: 'alice' })
    const main = within(await screen.findByRole('main'))
    expect(await main.findByRole('link', { name: 'Upload' })).toBeInTheDocument()
    expect(main.queryByRole('link', { name: 'Create repository' })).not.toBeInTheDocument()
    expect(
      await main.findByRole('link', { name: 'Search packages and images' }),
    ).toBeInTheDocument()
    expect(main.queryByRole('link', { name: 'Routing rules' })).not.toBeInTheDocument()
    // Nothing to run for a developer, so the group is not there either.
    expect(main.queryByRole('heading', { name: 'Run' })).not.toBeInTheDocument()
    expect(main.queryByRole('link', { name: 'View audit log' })).not.toBeInTheDocument()
  })

  it('invites an anonymous visitor to sign in and shows no actions', async () => {
    renderApp('/')
    const main = within(await screen.findByRole('main'))
    expect(await main.findByRole('link', { name: 'Sign in' })).toHaveAttribute('href', '/login')
    expect(main.queryByRole('link', { name: 'Upload' })).not.toBeInTheDocument()
  })

  it('shows a degraded system, failed tasks and a store that is nearly full', async () => {
    renderApp('/', {
      user: 'admin',
      overrides: [
        answer({
          storage: [{ blob_store: 'fast', used_bytes: 95, quota_bytes: 100, health: 'ok' }],
          failed_tasks: [FAILED_RUN],
          setup_checklist: [],
          degraded: true,
        }),
      ],
    })
    const main = within(await screen.findByRole('main'))
    expect(
      await main.findByText('Some parts of this page could not be loaded.'),
    ).toBeInTheDocument()
    expect(main.getByRole('link', { name: 'View status' })).toHaveAttribute(
      'href',
      '/admin/system/status',
    )
    expect(main.getByRole('heading', { name: 'Failed task runs' })).toBeInTheDocument()
    expect(main.getByText('blob_store_unavailable')).toBeInTheDocument()
    expect(main.getByRole('progressbar', { name: 'Usage of fast' })).toHaveAttribute(
      'aria-valuenow',
      '95',
    )
    expect(main.getByText(/\(95%\)/)).toBeInTheDocument()
  })

  it('gives each run of the failed list its own status', async () => {
    renderApp('/', {
      user: 'admin',
      overrides: [answer({ failed_tasks: [FAILED_RUN, ABANDONED_RUN] })],
    })
    const block = within(await screen.findByRole('region', { name: 'Failed task runs' }))
    const [failed, abandoned, ...others] = block.getAllByRole('listitem')
    expect(others).toHaveLength(0)
    expect(failed).toHaveTextContent('Failed')
    expect(abandoned).toHaveTextContent('Abandoned')
    expect(abandoned).not.toHaveTextContent('Failed')
  })

  it('must_not_show_a_list_of_failed_runs_when_there_are_none', async () => {
    renderApp('/', { user: 'admin', overrides: [answer({ failed_tasks: [] })] })
    const main = within(await screen.findByRole('main'))
    expect(await main.findByRole('heading', { name: 'Recent activity' })).toBeInTheDocument()
    expect(main.queryByRole('heading', { name: 'Failed task runs' })).not.toBeInTheDocument()
  })

  it('has no accessibility violations with every part on the page', async () => {
    renderApp('/', { user: 'admin', overrides: [answer({ failed_tasks: [FAILED_RUN] })] })
    const main = await screen.findByRole('main')
    await within(main).findByRole('heading', { name: 'Failed task runs' })
    await expectNoA11yViolations(main)
  })

  it.each([
    ['Blob stores', { storage: null }],
    ['Setup', { setup_checklist: null }],
    ['Recent activity', { recent_activity: null }],
  ] as const)('says that %s could not be loaded and keeps the other parts', async (name, lost) => {
    renderApp('/', { user: 'admin', overrides: [answer({ ...lost, degraded: true })] })
    const main = within(await screen.findByRole('main'))
    expect(
      await main.findByText('Some parts of this page could not be loaded.'),
    ).toBeInTheDocument()
    expect(main.getAllByText(UNAVAILABLE)).toHaveLength(1)
    expect(main.queryByText('No recent activity.') === null).toBe(name === 'Recent activity')
    expect(main.getByRole('link', { name: '2 repositories' })).toBeInTheDocument()
    // One heading each: the failed part carries its own title, not that of a neighbour.
    for (const other of ['Blob stores', 'Setup', 'Recent activity']) {
      expect(main.getByRole('heading', { name: other })).toBeInTheDocument()
    }
  })

  it('must_not_call_a_part_the_caller_may_not_see_failed', async () => {
    renderApp('/', { user: 'alice', overrides: [answer(FOR_A_DEVELOPER)] })
    const main = within(await screen.findByRole('main'))
    expect(await main.findByRole('link', { name: '2 repositories' })).toBeInTheDocument()
    expect(main.queryByText(UNAVAILABLE)).not.toBeInTheDocument()
    expect(main.queryByRole('heading', { name: 'Blob stores' })).not.toBeInTheDocument()
    expect(main.queryByRole('heading', { name: 'Recent activity' })).not.toBeInTheDocument()
  })

  it('must_not_mark_a_store_healthy_when_nothing_is_reported_wrong', async () => {
    renderApp('/', { user: 'admin', overrides: [answer({})] })
    const main = within(await screen.findByRole('main'))
    expect(await main.findByText('fast')).toBeInTheDocument()
    expect(main.queryByText('Healthy')).not.toBeInTheDocument()
  })

  it('must_not_show_a_finished_checklist_as_failed', async () => {
    renderApp('/', { user: 'admin', overrides: [answer({ setup_checklist: [] })] })
    const main = within(await screen.findByRole('main'))
    expect(await main.findByRole('heading', { name: 'Blob stores' })).toBeInTheDocument()
    expect(main.queryByRole('heading', { name: 'Setup' })).not.toBeInTheDocument()
    expect(main.queryByText(UNAVAILABLE)).not.toBeInTheDocument()
  })
})
