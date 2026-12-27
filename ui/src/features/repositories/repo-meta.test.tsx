import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { RepositoryView } from './api'
import {
  FormatBadge,
  OnlineBadge,
  ProblemWords,
  RepoTypeBadge,
  UpstreamBadge,
  formatBlockClass,
  formatFillClass,
  needsAttention,
  repositoryProblems,
} from './repo-meta'

type Upstream = NonNullable<RepositoryView['upstream']>

function upstream(state: Upstream['state']): Upstream {
  return {
    state,
    blocked_until: null,
    last_error_code: null,
    last_checked_at: null,
    circuit: 'closed',
  }
}

describe('format colors', () => {
  it('gives each known format its own fill', () => {
    const formats = ['maven2', 'npm', 'pypi', 'docker', 'oci', 'helm', 'raw', 'pub']
    const fills = formats.map(formatFillClass)
    expect(new Set(fills).size).toBe(formats.length)
    expect(fills.every((fill) => /^bg-format-[1-8]$/.test(fill))).toBe(true)
  })

  it('pairs the fill of a block with the text color drawn on it', () => {
    expect(formatBlockClass('docker')).toBe(`${formatFillClass('docker')} text-on-format`)
  })

  it('draws a format it does not know in the neutral ink', () => {
    expect(formatFillClass('rpm')).toBe('bg-primary')
    expect(formatBlockClass('rpm')).toBe('bg-primary text-on-primary')
  })
})

describe('repository state', () => {
  it('finds nothing wrong with an online repository whose upstream answers', () => {
    expect(repositoryProblems({ online: true, upstream: null })).toEqual([])
    expect(repositoryProblems({ online: true, upstream: upstream('ok') })).toEqual([])
    expect(needsAttention({ online: true, upstream: upstream('ok') })).toBe(false)
  })

  it('names an offline repository and an upstream in trouble', () => {
    const problems = repositoryProblems({ online: false, upstream: upstream('auto_blocked') })
    expect(problems.map((problem) => problem.label)).toEqual(['Offline', 'Upstream auto-blocked'])
    expect(needsAttention({ online: false, upstream: null })).toBe(true)
    expect(needsAttention({ online: true, upstream: upstream('degraded') })).toBe(true)
    expect(needsAttention({ online: true, upstream: upstream('blocked') })).toBe(true)
  })

  it('says an unchecked upstream without asking for attention', () => {
    const repo = { online: true, upstream: upstream('unknown') }
    expect(repositoryProblems(repo).map((problem) => problem.label)).toEqual(['Upstream unknown'])
    expect(needsAttention(repo)).toBe(false)
  })

  it('reads a state it does not know as unknown', () => {
    const repo = { online: true, upstream: { ...upstream('ok'), state: 'paused' as never } }
    expect(repositoryProblems(repo).map((problem) => problem.label)).toEqual(['Upstream unknown'])
  })
})

describe('marks', () => {
  it('writes the format, the type and the state as words', () => {
    render(
      <>
        <FormatBadge format="maven2" />
        <RepoTypeBadge type="proxy" />
        <OnlineBadge online />
        <OnlineBadge online={false} />
        <UpstreamBadge state="auto_blocked" />
        <UpstreamBadge state="paused" />
      </>,
    )
    expect(screen.getByText('Maven')).toBeInTheDocument()
    expect(screen.getByText('Proxy')).toBeInTheDocument()
    expect(screen.getByText('Online')).toBeInTheDocument()
    expect(screen.getByText('Offline')).toBeInTheDocument()
    expect(screen.getByText('Upstream auto-blocked')).toBeInTheDocument()
    expect(screen.getByText('Upstream unknown')).toBeInTheDocument()
  })

  it('writes the problems of a repository and nothing for a healthy one', () => {
    const { container, rerender } = render(
      <ProblemWords repo={{ online: false, upstream: upstream('degraded') }} />,
    )
    expect(screen.getByText('Offline')).toBeInTheDocument()
    expect(screen.getByText('Upstream degraded')).toBeInTheDocument()
    rerender(<ProblemWords repo={{ online: true, upstream: upstream('ok') }} />)
    expect(container).toBeEmptyDOMElement()
  })
})
