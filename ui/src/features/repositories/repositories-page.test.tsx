import { configure, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { beforeEach, describe, expect, it } from 'vitest'
import { resetContent } from '@/features/components/mock-content'
import { buildRepositories } from '@/mocks/data'
import { serveDeferred } from '@/test/deferred'
import { expectNoA11yViolations, renderApp } from '@/test/utils'
import { resetRepositories } from './mock-state'

// The first renders of a file are slow when many test files run at once.
configure({ asyncUtilTimeout: 10_000 })

beforeEach(() => {
  resetRepositories()
  resetContent()
  serveDeferred('deleteRepository')
})

async function listLoaded() {
  return screen.findByRole('link', { name: 'maven-releases' })
}

/** The description of the page, shown when there are no sizes to sum up. */
const DESCRIPTION = /^Package and image repositories in one list/

async function mapLoaded() {
  return screen.findByRole('img', { name: /^Storage by format: / })
}

describe('repository list', () => {
  it('shows name, address, format, type, blob store and usage of each repository', async () => {
    const { container } = renderApp('/repositories?q=maven-releases', { user: 'admin' })
    await listLoaded()
    await mapLoaded()
    const row = screen.getByRole('row', { name: /maven-releases/ })
    expect(within(row).getByText('Maven')).toBeInTheDocument()
    expect(within(row).getByText('Hosted')).toBeInTheDocument()
    expect(within(row).getByText('default')).toBeInTheDocument()
    expect(within(row).getByText(/\d (B|KiB|MiB|GiB)$/)).toBeInTheDocument()
    expect(screen.getByRole('columnheader', { name: /Blob store/ })).toBeInTheDocument()
    expect(
      within(row).getByText('https://repo.example.org/repository/maven-releases/'),
    ).toBeVisible()
    expect(
      within(row).getByRole('button', { name: /^Copy URL of maven-releases/ }),
    ).toBeInTheDocument()
    await expectNoA11yViolations(container)
  })

  it('must_not_show_the_blob_store_to_a_caller_who_is_no_administrator', async () => {
    renderApp('/repositories?q=maven-releases', { user: 'alice' })
    await listLoaded()
    const row = screen.getByRole('row', { name: /maven-releases/ })
    expect(within(row).getByText('Hosted')).toBeInTheDocument()
    expect(within(row).queryByText('default')).not.toBeInTheDocument()
    expect(screen.queryByRole('columnheader', { name: /Blob store/ })).not.toBeInTheDocument()
    // The summary and the map are counted from the same answer, without the settings.
    expect(await mapLoaded()).toBeInTheDocument()
    expect(screen.getByText(/ in \d+ repositories\.$/)).toBeInTheDocument()
  })

  it('says the state of a repository in words only when something is wrong', async () => {
    renderApp('/repositories?q=-releases', { user: 'admin' })
    await listLoaded()
    const healthy = screen.getByRole('row', { name: /maven-releases/ })
    expect(within(healthy).queryByText('Online')).not.toBeInTheDocument()
    expect(within(healthy).queryByText('Offline')).not.toBeInTheDocument()
    // The seed switches every 17th repository offline: helm-releases is the first of them.
    const offline = screen.getByRole('row', { name: /helm-releases/ })
    expect(within(offline).getByText('Offline')).toBeInTheDocument()
    expect(within(offline).getByRole('link', { name: 'helm-releases' })).toHaveAttribute(
      'href',
      '/repositories/helm-releases',
    )
  })

  it('sums up and maps every repository, whatever the list filters', async () => {
    renderApp('/repositories?q=maven-releases', { user: 'admin' })
    await listLoaded()
    const map = await mapLoaded()
    // 28 well known repositories and 100 team ones; the list shows one of them.
    expect(screen.getByText(/ in 128 repositories\.$/)).toBeInTheDocument()
    // Every one of the seven formats is in the label of the picture, with its total.
    const totals = (map.getAttribute('aria-label') ?? '').split(': ')[1] ?? ''
    expect(totals.split(', ')).toHaveLength(7)
    expect(map).toHaveAccessibleName(/ Maven \d/)
    // The picture is no navigation: the legend under it is.
    expect(map.querySelectorAll('a, button, [tabindex]')).toHaveLength(0)
    expect(map.querySelectorAll('[data-format]')).toHaveLength(7)
    const legend = screen.getByRole('list', { name: 'Formats on the map' })
    const formats = within(legend).getAllByRole('link')
    expect(formats.map((link) => link.getAttribute('href')).sort()).toEqual([
      '/repositories?format=docker',
      '/repositories?format=helm',
      '/repositories?format=maven2',
      '/repositories?format=npm',
      '/repositories?format=pub',
      '/repositories?format=pypi',
      '/repositories?format=raw',
    ])
    expect(within(legend).getByRole('link', { name: /^Maven / })).toBeInTheDocument()
  })

  it('filters the list to offline repositories from the summary and back', async () => {
    const user = userEvent.setup()
    const { router } = renderApp('/repositories', { user: 'admin' })
    await listLoaded()
    const offline = await screen.findByRole('button', { name: '7 offline' })
    expect(offline).toHaveAttribute('aria-pressed', 'false')
    await user.click(offline)
    await waitFor(() => expect(router.state.location.search).toMatchObject({ online: 'false' }))
    await waitFor(() =>
      expect(screen.queryByRole('link', { name: 'maven-releases' })).not.toBeInTheDocument(),
    )
    expect(await screen.findByRole('link', { name: 'helm-releases' })).toBeInTheDocument()
    expect(screen.getByText('7 rows - All results loaded')).toBeInTheDocument()
    expect(offline).toHaveAttribute('aria-pressed', 'true')
    await user.click(offline)
    expect(await listLoaded()).toBeInTheDocument()
    expect(offline).toHaveAttribute('aria-pressed', 'false')
  })

  it('shows no map and the plain description when no repository matches the caller', async () => {
    renderApp('/repositories', {
      user: 'admin',
      overrides: [
        http.get('/api/v1/repositories', () => HttpResponse.json({ items: [], next: null })),
      ],
    })
    expect(await screen.findByText('No repositories yet')).toBeInTheDocument()
    expect(await screen.findByText(DESCRIPTION)).toBeInTheDocument()
    expect(screen.queryByRole('img', { name: /^Storage by format/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /offline$/ })).not.toBeInTheDocument()
  })

  it('says that the map covers only the first page when the server has more', async () => {
    renderApp('/repositories?q=maven-releases', {
      user: 'admin',
      overrides: [
        http.get('/api/v1/repositories', ({ request }) => {
          const url = new URL(request.url)
          if (url.searchParams.get('limit') !== '1000') return undefined
          return HttpResponse.json({ items: buildRepositories().slice(0, 3), next: 'more' })
        }),
      ],
    })
    await listLoaded()
    await mapLoaded()
    expect(screen.getByText(/^At least .+ in the first 3 repositories\.$/)).toBeInTheDocument()
    expect(screen.getByText(/^Map of the first 3 repositories\./)).toBeInTheDocument()
  })

  it('says that repositories without a size are left out of the sum', async () => {
    const [first, second, third] = buildRepositories()
    if (!first || !second || !third) throw new Error('the seed holds at least three repositories')
    const stats = { component_count: 1, asset_count: 1, as_of: '2026-11-05T08:00:00Z' }
    const items = [
      { ...first, online: true, stats: { ...stats, size_bytes: 1024 } },
      { ...second, online: true, stats: { ...stats, size_bytes: 1024 } },
      { ...third, online: true, stats: null, health: null },
    ]
    renderApp('/repositories?q=maven-releases', {
      user: 'alice',
      overrides: [
        http.get('/api/v1/repositories', ({ request }) => {
          const url = new URL(request.url)
          if (url.searchParams.get('limit') !== '1000') return undefined
          return HttpResponse.json({ items, next: null })
        }),
      ],
    })
    await listLoaded()
    const summary = await screen.findByText(/ in 3 repositories\./)
    expect(summary).toHaveTextContent(
      '2 KiB in 3 repositories. The size of 1 of them is not shown to you and is not counted.',
    )
  })

  it('must_not_sum_up_sizes_for_a_caller_who_gets_none', async () => {
    // A caller whose content selectors hide a part of every repository gets no numbers at all.
    const items = buildRepositories()
      .slice(0, 2)
      .map((repo) => ({ ...repo, online: true, stats: null, health: null }))
    renderApp('/repositories?q=maven-releases', {
      user: 'alice',
      overrides: [
        http.get('/api/v1/repositories', ({ request }) => {
          const url = new URL(request.url)
          if (url.searchParams.get('limit') !== '1000') return undefined
          return HttpResponse.json({ items, next: null })
        }),
      ],
    })
    await listLoaded()
    expect(
      await screen.findByText('2 repositories. Their sizes are not shown to you.'),
    ).toBeInTheDocument()
    expect(screen.queryByRole('img', { name: /^Storage by format/ })).not.toBeInTheDocument()
  })

  it('keeps the list working and offers a retry when the sizes cannot be loaded', async () => {
    const user = userEvent.setup()
    let failing = true
    renderApp('/repositories?q=maven-releases', {
      user: 'admin',
      overrides: [
        http.get('/api/v1/repositories', ({ request }) => {
          const url = new URL(request.url)
          if (url.searchParams.get('limit') !== '1000' || !failing) return undefined
          return HttpResponse.json(
            { error: { code: 'invalid_query', message: 'Failed', request_id: 'req-map' } },
            { status: 400 },
          )
        }),
      ],
    })
    await listLoaded()
    expect(await screen.findByText('The storage map could not be loaded.')).toBeInTheDocument()
    expect(screen.getByText(DESCRIPTION)).toBeInTheDocument()
    failing = false
    await user.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await mapLoaded()).toBeInTheDocument()
  })

  it('keeps the filters in the address bar and narrows the list server side', async () => {
    const user = userEvent.setup()
    const { router } = renderApp('/repositories', { user: 'admin' })
    await listLoaded()
    await user.selectOptions(screen.getByLabelText('Type'), 'proxy')
    await waitFor(() => expect(router.state.location.search).toMatchObject({ repo_type: 'proxy' }))
    await waitFor(() =>
      expect(screen.queryByRole('link', { name: 'maven-releases' })).not.toBeInTheDocument(),
    )
    expect(await screen.findByRole('link', { name: 'maven-proxy' })).toBeInTheDocument()
    expect(screen.getByRole('list', { name: 'Active filters' })).toHaveTextContent('Proxy')
  })

  it('shows the filtered empty state with a way back', async () => {
    const user = userEvent.setup()
    renderApp('/repositories?q=zzz-nothing-matches', { user: 'admin' })
    expect(await screen.findByText('No results for these filters')).toBeInTheDocument()
    await user.click(screen.getAllByRole('button', { name: 'Clear filters' })[0]!)
    expect(await listLoaded()).toBeInTheDocument()
  })

  it('pages with load more and keeps what was loaded', async () => {
    const user = userEvent.setup()
    renderApp('/repositories', { user: 'admin' })
    await listLoaded()
    expect(screen.getByText('50 rows')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Load more' }))
    expect(await screen.findByText('100 rows')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'maven-releases' })).toBeInTheDocument()
  })

  it('offers an administrator the create button and a row menu with edit and delete', async () => {
    const user = userEvent.setup()
    renderApp('/repositories?q=maven-releases', { user: 'admin' })
    await listLoaded()
    expect(screen.getByRole('link', { name: 'Create repository' })).toHaveAttribute(
      'href',
      '/repositories/new',
    )
    await user.click(screen.getByRole('button', { name: 'Actions for maven-releases' }))
    expect(await screen.findByRole('menuitem', { name: 'Open' })).toBeInTheDocument()
    expect(screen.getByRole('menuitem', { name: 'Client setup' })).toBeInTheDocument()
    expect(screen.getByRole('menuitem', { name: 'Edit' })).toHaveAttribute(
      'href',
      '/repositories/maven-releases/settings',
    )
    expect(screen.getByRole('menuitem', { name: 'Delete' })).toBeInTheDocument()
  })

  it('must_not_offer_create_edit_or_delete_to_a_user_without_the_privilege', async () => {
    const user = userEvent.setup()
    renderApp('/repositories?q=maven-releases', { user: 'alice' })
    await listLoaded()
    expect(screen.queryByRole('link', { name: 'Create repository' })).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Actions for maven-releases' }))
    expect(await screen.findByRole('menuitem', { name: 'Open' })).toBeInTheDocument()
    expect(screen.queryByRole('menuitem', { name: 'Edit' })).not.toBeInTheDocument()
    expect(screen.queryByRole('menuitem', { name: 'Delete' })).not.toBeInTheDocument()
  })

  it('shows an anonymous visitor only the public repositories', async () => {
    renderApp('/repositories?q=maven')
    expect(await screen.findByRole('link', { name: 'maven-proxy' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'maven-releases' })).not.toBeInTheDocument()
  })

  it('must_not_delete_a_repository_without_a_confirmation_that_names_it', async () => {
    const user = userEvent.setup()
    renderApp('/repositories?q=team-005', { user: 'admin' })
    await screen.findByRole('link', { name: 'team-005-raw' })
    await user.click(screen.getByRole('button', { name: 'Actions for team-005-raw' }))
    await user.click(await screen.findByRole('menuitem', { name: 'Delete' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('Delete repository team-005-raw?')
    const confirm = within(dialog).getByRole('button', { name: 'Delete' })
    expect(confirm).toBeDisabled()
    await user.type(within(dialog).getByRole('textbox'), 'team-005-ra')
    expect(confirm).toBeDisabled()
    await user.type(within(dialog).getByRole('textbox'), 'w')
    expect(confirm).toBeEnabled()
    await user.click(confirm)
    await waitFor(() =>
      expect(screen.queryByRole('link', { name: 'team-005-raw' })).not.toBeInTheDocument(),
    )
    expect(await screen.findByText('Repository team-005-raw deleted.')).toBeInTheDocument()
  })

  it('asks again before deleting a repository that still holds components', async () => {
    const user = userEvent.setup()
    renderApp('/repositories?q=team-002', { user: 'admin' })
    await screen.findByRole('link', { name: 'team-002-pypi' })
    await user.click(screen.getByRole('button', { name: 'Actions for team-002-pypi' }))
    await user.click(await screen.findByRole('menuitem', { name: 'Delete' }))
    const dialog = await screen.findByRole('alertdialog')
    await user.type(within(dialog).getByRole('textbox'), 'team-002-pypi')
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }))
    // The server refused: the same dialog now names the content and asks once more.
    expect(await within(dialog).findByText(/still holds \d+ components/)).toBeInTheDocument()
    // The page behind a modal dialog is hidden from assistive tech, so look for it explicitly.
    expect(screen.getByRole('link', { name: 'team-002-pypi', hidden: true })).toBeInTheDocument()
    await user.click(within(dialog).getByRole('button', { name: 'Delete repository and content' }))
    await waitFor(() =>
      expect(screen.queryByRole('link', { name: 'team-002-pypi' })).not.toBeInTheDocument(),
    )
  })

  it('lists the groups that still use a repository and deletes nothing', async () => {
    const user = userEvent.setup()
    renderApp('/repositories?q=maven-releases', { user: 'admin' })
    await listLoaded()
    await user.click(screen.getByRole('button', { name: 'Actions for maven-releases' }))
    await user.click(await screen.findByRole('menuitem', { name: 'Delete' }))
    const dialog = await screen.findByRole('alertdialog')
    await user.type(within(dialog).getByRole('textbox'), 'maven-releases')
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }))
    expect(await within(dialog).findByText('These objects depend on it')).toBeInTheDocument()
    expect(within(dialog).getByText('maven-group')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'maven-releases', hidden: true })).toBeInTheDocument()
  })

  it('shows the error with its code and request id and waits out Retry-After', async () => {
    renderApp('/repositories?q=error503', { user: 'admin' })
    expect(await screen.findByText('The list could not be loaded')).toBeInTheDocument()
    expect(screen.getByText('store_unavailable')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Retry/ })).toBeDisabled()
    expect(screen.getAllByText(/^0192f6c4-/).length).toBeGreaterThan(0)
  })

  it('opens the client setup of a repository in a drawer', async () => {
    const user = userEvent.setup()
    renderApp('/repositories?q=npm-releases', { user: 'admin' })
    await screen.findByRole('link', { name: 'npm-releases' })
    await user.click(screen.getByRole('button', { name: 'Actions for npm-releases' }))
    await user.click(await screen.findByRole('menuitem', { name: 'Client setup' }))
    const drawer = await screen.findByRole('dialog', { name: 'Client setup for npm-releases' })
    expect(await within(drawer).findByText('Resolve through the repository')).toBeInTheDocument()
    expect(within(drawer).getByRole('tab', { name: 'npm' })).toBeInTheDocument()
  })
})
