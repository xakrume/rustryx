import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { expectNoA11yViolations } from '@/test/utils'
import { StatusBadge, type StatusKind } from './status-badge'

const KINDS: StatusKind[] = ['ok', 'warning', 'error', 'info', 'neutral', 'unknown']

describe('StatusBadge', () => {
  it('must_not_rely_on_color_alone: every status is named in words', () => {
    const { container } = render(
      <ul>
        {KINDS.map((kind) => (
          <li key={kind}>
            <StatusBadge status={kind} />
          </li>
        ))}
      </ul>,
    )
    const items = [...container.querySelectorAll('li')]
    expect(items).toHaveLength(KINDS.length)
    for (const li of items) {
      expect(li.textContent?.trim().length).toBeGreaterThan(0)
    }
    // Two statuses may share a color (neutral and unknown do), never their words.
    expect(new Set(items.map((li) => li.textContent)).size).toBe(KINDS.length)
  })

  it('must_not_put_the_color_mark_into_the_accessible_text', () => {
    render(<StatusBadge status="ok" label="Online" />)
    const badge = screen.getByText('Online').parentElement
    expect(badge).toHaveAttribute('data-status', 'ok')
    // The square is a pseudo element of the badge: the only child is the label.
    expect(badge?.children).toHaveLength(1)
    expect(badge).toHaveTextContent(/^Online$/)
  })

  it('shows a custom label', () => {
    render(<StatusBadge status="error" label="Unreachable" />)
    expect(screen.getByText('Unreachable')).toBeInTheDocument()
  })

  it('has no accessibility violations', async () => {
    const { container } = render(<StatusBadge status="warning" label="Degraded" />)
    await expectNoA11yViolations(container)
  })
})
