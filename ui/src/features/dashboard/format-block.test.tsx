import { configure, screen, waitFor, within } from '@testing-library/react'
import { delay, http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { repositoryKeys } from '@/features/repositories/api'
import { renderApp } from '@/test/utils'
import { answer, listOf, repositoryOf } from './summary-fixture'

configure({ asyncUtilTimeout: 10_000 })

const COUNTS = {
  repositories: { total: 4, offline: 0, by_format: { npm: 3, raw: 1 }, by_type: { hosted: 4 } },
}

const block = async () => within(await screen.findByRole('region', { name: 'Content by format' }))

const headers = (region: Awaited<ReturnType<typeof block>>) =>
  region.getAllByRole('columnheader').map((cell) => cell.textContent)

describe('content by format', () => {
  it('lists every format with its repositories, size and share, and the total', async () => {
    const items = [repositoryOf('npm', 1024), repositoryOf('raw', 3072)]
    renderApp('/', { user: 'admin', overrides: [answer(COUNTS), listOf(items)] })
    const formats = await block()
    expect(await formats.findByRole('columnheader', { name: 'Size' })).toBeInTheDocument()
    expect(headers(formats)).toEqual(['Format', 'Repositories', 'Size', 'Share'])
    expect(formats.getAllByRole('row').map((row) => row.textContent)).toEqual([
      'FormatRepositoriesSizeShare',
      'Raw13 GiB75.0%',
      'npm31 GiB25.0%',
      'All formats44 GiB100%',
    ])
    expect(
      formats.getByRole('img', { name: 'Share of stored content by format: Raw 75.0%, npm 25.0%' }),
    ).toBeInTheDocument()
    expect(formats.getByRole('link', { name: 'Raw' })).toHaveAttribute(
      'href',
      '/repositories?format=raw',
    )
    expect(formats.getByRole('link', { name: 'All repositories' })).toHaveAttribute(
      'href',
      '/repositories',
    )
  })

  it('says that a part of the sizes is not counted', async () => {
    const items = [repositoryOf('npm', 1024), repositoryOf('raw', null)]
    renderApp('/', { user: 'alice', overrides: [answer(COUNTS), listOf(items, 'more')] })
    const formats = await block()
    expect(await formats.findByText(/size of 1 of them is not shown to you/)).toBeInTheDocument()
    expect(formats.getByText(/Sizes of the first 2 repositories/)).toBeInTheDocument()
    expect(formats.getByRole('row', { name: 'Raw 1 - -' })).toBeInTheDocument()
  })

  it('must_not_break_the_page_when_the_sizes_cannot_be_loaded', async () => {
    const failing = http.get('/api/v1/repositories', () =>
      HttpResponse.json(
        { error: { code: 'store_unavailable', message: 'down', request_id: 'r' } },
        { status: 503 },
      ),
    )
    const { queryClient } = renderApp('/', {
      user: 'admin',
      overrides: [answer(COUNTS), failing],
    })
    const formats = await block()
    await waitFor(() =>
      expect(queryClient.getQueryState(repositoryKeys.storage())?.status).toBe('error'),
    )
    expect(headers(formats)).toEqual(['Format', 'Repositories'])
    expect(
      formats.getByRole('img', { name: 'Share of repositories by format: npm 75.0%, Raw 25.0%' }),
    ).toBeInTheDocument()
    expect(screen.queryByText('store_unavailable')).not.toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Recent activity' })).toBeInTheDocument()
  })

  it('works from the counts while the sizes load', async () => {
    const pending = http.get('/api/v1/repositories', async () => {
      await delay('infinite')
      return HttpResponse.json({ items: [], next: null })
    })
    renderApp('/', { overrides: [answer(COUNTS), pending] })
    const formats = await block()
    expect(headers(formats)).toEqual(['Format', 'Repositories'])
    expect(formats.getByRole('row', { name: 'npm 3' })).toBeInTheDocument()
  })

  it('says that there is nothing to show for no repositories', async () => {
    const none = { total: 0, offline: 0, by_format: {}, by_type: {} }
    renderApp('/', { overrides: [answer({ repositories: none }), listOf([])] })
    const formats = await block()
    expect(formats.getByText('There are no repositories to show.')).toBeInTheDocument()
    expect(formats.queryByRole('table')).not.toBeInTheDocument()
    expect(formats.queryByRole('img')).not.toBeInTheDocument()
  })
})
