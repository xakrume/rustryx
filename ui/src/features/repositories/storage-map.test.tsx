import {
  createMemoryHistory,
  createRootRoute,
  createRouter,
  RouterProvider,
} from '@tanstack/react-router'
import { render, screen, within } from '@testing-library/react'
import type { ReactNode } from 'react'
import { describe, expect, it } from 'vitest'
import { expectNoA11yViolations } from '@/test/utils'
import { StorageMap, type StorageMapItem } from './storage-map'

const GIB = 1024 ** 3
const TOTALS = 'Storage by format: Docker 48 GiB, Helm 38 GiB, Maven 23 GiB, npm 22 GiB.'

/** A bare router gives the links of the legend something to resolve against. */
function renderMap(ui: ReactNode) {
  const root = createRootRoute({
    component: () => (
      <>
        {ui}
        <p>rendered</p>
      </>
    ),
  })
  const router = createRouter({
    routeTree: root,
    history: createMemoryHistory({ initialEntries: ['/'] }),
  })
  return render(<RouterProvider router={router} />)
}

function repo(
  name: string,
  format: string,
  gib: number,
  state: Partial<Pick<StorageMapItem, 'online' | 'upstream'>> = {},
): StorageMapItem {
  return { name, format, sizeBytes: gib * GIB, online: true, upstream: null, ...state }
}

function upstream(state: 'ok' | 'degraded' | 'unknown'): StorageMapItem['upstream'] {
  return {
    state,
    blocked_until: null,
    last_error_code: null,
    last_checked_at: null,
    circuit: 'closed',
  }
}

/** The map: one image, whatever its label says after the totals. */
async function findMap(): Promise<HTMLElement> {
  return screen.findByRole('img', { name: /^Storage by format: / })
}

/** The block of the map whose tooltip is exactly this. */
function block(map: HTMLElement, title: string): HTMLElement {
  return within(map).getByTitle(title)
}

const blocks = (map: HTMLElement): Element[] => [...map.querySelectorAll('[data-block]')]
const flags = (scope: HTMLElement): Element[] => [...scope.querySelectorAll('[data-flag]')]

/** 131 GiB: Docker 48, Helm 38, Maven 23, npm 22. The empty raw repository has no area. */
const REPOSITORIES: readonly StorageMapItem[] = [
  repo('maven-releases', 'maven2', 23),
  repo('docker-proxy', 'docker', 18),
  repo('docker-cache', 'docker', 2),
  repo('docker-releases', 'docker', 28, { online: false }),
  repo('helm-proxy', 'helm', 38, { upstream: upstream('ok') }),
  repo('npm-proxy', 'npm', 22, { upstream: upstream('degraded') }),
  repo('raw-empty', 'raw', 0, { online: false }),
]

describe('StorageMap', () => {
  it('is one image whose label gives the total of every format, biggest first', async () => {
    const { container } = renderMap(<StorageMap repositories={REPOSITORIES} />)
    const map = await findMap()
    expect(map).toHaveAccessibleName(`${TOTALS} 2 repositories on the map need attention.`)
    expect(screen.getAllByRole('img')).toHaveLength(1)
    await expectNoA11yViolations(container)
  })

  it('leaves the flags out of the label when every repository is healthy', async () => {
    const healthy = REPOSITORIES.map((item) => ({ ...item, online: true, upstream: null }))
    renderMap(<StorageMap repositories={healthy} />)
    expect(await findMap()).toHaveAccessibleName(TOTALS)
  })

  it('counts a single flagged repository in the singular', async () => {
    renderMap(<StorageMap repositories={[repo('npm-releases', 'npm', 2, { online: false })]} />)
    const label = 'Storage by format: npm 2 GiB. 1 repository on the map needs attention.'
    expect(await findMap()).toHaveAccessibleName(label)
  })

  it('draws every repository that holds bytes as a block, not as a link', async () => {
    renderMap(<StorageMap repositories={REPOSITORIES} />)
    const map = await findMap()
    expect(blocks(map)).toHaveLength(6)
    expect(block(map, 'maven-releases, Maven, 23 GiB')).toBeInTheDocument()
    expect(block(map, 'helm-proxy, Helm, 38 GiB')).toBeInTheDocument()
    expect(block(map, 'docker-cache, Docker, 2 GiB')).toBeInTheDocument()
    expect(within(map).queryByTitle(/raw-empty/)).not.toBeInTheDocument()
    // A picture: nothing in it is a link, a button or a stop for the keyboard.
    expect(map.querySelectorAll('a, button, [tabindex]')).toHaveLength(0)
    expect(within(map).queryAllByRole('link', { hidden: true })).toHaveLength(0)
  })

  it('hides the blocks from assistive technology', async () => {
    renderMap(<StorageMap repositories={REPOSITORIES} />)
    const map = await findMap()
    for (const item of blocks(map)) {
      expect(item.closest('[aria-hidden="true"]')).not.toBeNull()
    }
  })

  it('orders the columns by the size of their format', async () => {
    renderMap(<StorageMap repositories={REPOSITORIES} />)
    const map = await findMap()
    const columns = [...map.querySelectorAll('[data-format]')]
    const formats = columns.map((column) => column.getAttribute('data-format'))
    expect(formats).toEqual(['docker', 'helm', 'maven2', 'npm'])
    const counts = columns.map((column) => column.querySelectorAll('[data-block]').length)
    expect(counts).toEqual([3, 1, 1, 1])
  })

  it('places a block in its column by percentages', async () => {
    renderMap(<StorageMap repositories={REPOSITORIES} />)
    const map = await findMap()
    // The only repository of a format fills the column.
    expect(block(map, 'helm-proxy, Helm, 38 GiB')).toHaveStyle({
      left: '0%',
      top: '0%',
      width: '100%',
      height: '100%',
    })
    // Docker: 28 of 48 GiB down the left of the column, then 18 above 2 in what is left.
    expect(block(map, 'docker-releases, Docker, 28 GiB, Offline')).toHaveStyle({
      left: '0%',
      top: '0%',
      width: '58.3333%',
      height: '100%',
    })
    expect(block(map, 'docker-proxy, Docker, 18 GiB')).toHaveStyle({
      left: '58.3333%',
      top: '0%',
      width: '41.6667%',
      height: '90%',
    })
    expect(block(map, 'docker-cache, Docker, 2 GiB')).toHaveStyle({
      left: '58.3333%',
      top: '90%',
      width: '41.6667%',
      height: '10%',
    })
  })

  it('flags a repository that needs attention and says why in its tooltip', async () => {
    renderMap(<StorageMap repositories={REPOSITORIES} />)
    const map = await findMap()
    expect(flags(map)).toHaveLength(2)
    expect(flags(block(map, 'docker-releases, Docker, 28 GiB, Offline'))).toHaveLength(1)
    expect(flags(block(map, 'npm-proxy, npm, 22 GiB, Upstream degraded'))).toHaveLength(1)
    expect(flags(block(map, 'docker-proxy, Docker, 18 GiB'))).toHaveLength(0)
  })

  it('says an unchecked upstream in the tooltip without flagging it', async () => {
    const unchecked = repo('pypi-proxy', 'pypi', 4, { upstream: upstream('unknown') })
    renderMap(<StorageMap repositories={[unchecked]} />)
    const map = await findMap()
    expect(map).toHaveAccessibleName('Storage by format: PyPI 4 GiB.')
    expect(flags(block(map, 'pypi-proxy, PyPI, 4 GiB, Upstream unknown'))).toHaveLength(0)
  })

  it('writes the name and the size on large blocks only', async () => {
    renderMap(<StorageMap repositories={REPOSITORIES} />)
    const map = await findMap()
    expect(block(map, 'helm-proxy, Helm, 38 GiB')).toHaveTextContent('helm-proxy38 GiB')
    // A tenth of the height of its column: too low for a label.
    expect(block(map, 'docker-cache, Docker, 2 GiB')).toBeEmptyDOMElement()
  })

  it('draws a crowded format without folding any repository away', async () => {
    const sizes = Array.from({ length: 40 }, (_, index) => index + 1)
    const crowded = sizes.map((gib) => repo(`npm-${gib}`, 'npm', gib, { online: gib !== 2 }))
    const { container } = renderMap(<StorageMap repositories={crowded} />)
    const map = await findMap()
    expect(blocks(map)).toHaveLength(40)
    expect(flags(block(map, 'npm-2, npm, 2 GiB, Offline'))).toHaveLength(1)
    expect(flags(map)).toHaveLength(1)
    expect(screen.getAllByRole('link')).toHaveLength(1)
    await expectNoA11yViolations(container)
  })

  it('makes every format of the legend a link to the list filtered by it', async () => {
    renderMap(<StorageMap repositories={REPOSITORIES} />)
    const legend = await screen.findByRole('list', { name: 'Formats on the map' })
    const links = within(legend).getAllByRole('link')
    expect(links.map((link) => [link.getAttribute('href'), link.textContent])).toEqual([
      ['/repositories?format=docker', 'Docker 48 GiB'],
      ['/repositories?format=helm', 'Helm 38 GiB'],
      ['/repositories?format=maven2', 'Maven 23 GiB'],
      ['/repositories?format=npm', 'npm 22 GiB'],
    ])
    expect(within(legend).getAllByRole('listitem')).toHaveLength(4)
    const maven = within(legend).getByRole('link', { name: 'Maven 23 GiB' })
    expect(maven).toHaveAttribute('title', 'Show Maven repositories in the list')
    // The links of the legend are the only ones the component renders.
    expect(screen.getAllByRole('link')).toHaveLength(4)
  })

  it('shows a note under the legend when it is given one', async () => {
    renderMap(<StorageMap repositories={REPOSITORIES} note="Map of the first 6 repositories." />)
    expect(await screen.findByText('Map of the first 6 repositories.')).toBeInTheDocument()
  })

  it('renders nothing when there is no repository', async () => {
    renderMap(<StorageMap repositories={[]} note="A note without a map" />)
    await screen.findByText('rendered')
    expect(screen.queryByRole('img')).not.toBeInTheDocument()
    expect(screen.queryByRole('list')).not.toBeInTheDocument()
    expect(screen.queryByText('A note without a map')).not.toBeInTheDocument()
  })

  it('renders nothing when no repository holds any bytes', async () => {
    renderMap(<StorageMap repositories={[repo('raw-empty', 'raw', 0)]} />)
    await screen.findByText('rendered')
    expect(screen.queryByRole('img')).not.toBeInTheDocument()
    expect(screen.queryByRole('link')).not.toBeInTheDocument()
  })
})
