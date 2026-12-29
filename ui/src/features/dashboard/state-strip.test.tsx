import { configure, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { repositories } from '@/mocks/store'
import { renderApp } from '@/test/utils'
import { answer, FAILED_RUN, FOR_A_DEVELOPER } from './summary-fixture'

configure({ asyncUtilTimeout: 10_000 })

const strip = async () => within(await screen.findByRole('region', { name: 'State' }))

const labels = (region: Awaited<ReturnType<typeof strip>>) =>
  region.getAllByRole('term').map((term) => term.textContent)

describe('state strip', () => {
  it('shows an anonymous visitor the public repositories and the offline ones only', async () => {
    renderApp('/')
    const state = await strip()
    expect(labels(state)).toEqual(['Repositories', 'Offline'])
    const open = repositories.filter((r) => r.allow_anonymous).length
    expect(open).toBeLessThan(repositories.length)
    expect(state.getByRole('link', { name: `${open} repositories` })).toHaveAttribute(
      'href',
      '/repositories',
    )
  })

  it('shows a developer no cell for what only an administrator sees', async () => {
    renderApp('/', { user: 'alice', overrides: [answer(FOR_A_DEVELOPER)] })
    expect(labels(await strip())).toEqual(['Repositories', 'Offline'])
  })

  it('shows an administrator the blob stores too, and no cell for failed runs while there are none', async () => {
    renderApp('/', { user: 'admin' })
    const state = await strip()
    expect(labels(state)).toEqual(['Repositories', 'Offline', 'Blob stores'])
    expect(state.getByRole('link', { name: '114 hosted' })).toBeInTheDocument()
    expect(state.getByRole('link', { name: '7 group' })).toBeInTheDocument()
    const proxies = new URL(
      state.getByRole('link', { name: '7 proxy' }).getAttribute('href') ?? '',
      'http://localhost',
    )
    expect(proxies.pathname).toBe('/repositories')
    expect(proxies.searchParams.get('repo_type')).toBe('proxy')
    expect(state.getByText('1 degraded')).toBeInTheDocument()
    expect(await state.findByRole('link', { name: '2 blob stores' })).toHaveAttribute(
      'href',
      '/admin/blob-stores',
    )
  })

  it('links the offline count to the filtered list', async () => {
    renderApp('/', { user: 'admin' })
    const link = (await strip()).getByRole('link', { name: 'Open the offline repositories' })
    const url = new URL(link.getAttribute('href') ?? '', 'http://localhost')
    expect(url.pathname).toBe('/repositories')
    // The router quotes a string that would read back as a boolean.
    expect(url.searchParams.get('online')).toMatch(/^"?false"?$/)
  })

  it('must_not_call_the_stores_healthy_when_nothing_is_reported_wrong', async () => {
    renderApp('/', { user: 'admin', overrides: [answer({})] })
    const state = await strip()
    expect(state.getByText('Nothing is offline')).toBeInTheDocument()
    expect(state.queryByRole('link', { name: /offline/ })).not.toBeInTheDocument()
    expect(state.queryByText(/healthy/i)).not.toBeInTheDocument()
    // The fixture has one store that holds one byte.
    expect(state.getByText(/used$/)).toHaveTextContent(/^1 B used$/)
  })

  it('gives failed runs a cell that links to the tasks', async () => {
    renderApp('/', { user: 'admin', overrides: [answer({ failed_tasks: [FAILED_RUN] })] })
    const state = await strip()
    expect(labels(state)).toContain('Failed task runs')
    expect(state.getByRole('link', { name: 'Open the tasks' })).toHaveAttribute(
      'href',
      '/admin/tasks',
    )
  })
})
