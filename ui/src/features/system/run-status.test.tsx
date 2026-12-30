import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { RunStatusBadge } from './run-status'

describe('RunStatusBadge', () => {
  it.each([
    ['failed', 'Failed', 'error'],
    ['cancelled', 'Cancelled', 'neutral'],
    ['skipped', 'Skipped', 'neutral'],
    ['abandoned', 'Abandoned', 'warning'],
    ['stopped', 'Stopped', 'neutral'],
  ])('names a run that is %s', (status, label, kind) => {
    render(<RunStatusBadge status={status} />)
    expect(screen.getByText(label).closest('[data-status]')).toHaveAttribute('data-status', kind)
  })

  it('shows a status of a newer server as it is', () => {
    render(<RunStatusBadge status="paused" />)
    expect(screen.getByText('paused').closest('[data-status]')).toHaveAttribute(
      'data-status',
      'unknown',
    )
  })
})
