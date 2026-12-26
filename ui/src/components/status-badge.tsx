import type { ComponentProps } from 'react'
import { Badge } from '@/components/ui/badge'
import { t } from '@/i18n'

export type StatusKind = 'ok' | 'warning' | 'error' | 'info' | 'neutral' | 'unknown'

const config = {
  ok: { variant: 'success', labelKey: 'status.ok' },
  warning: { variant: 'warning', labelKey: 'status.warning' },
  error: { variant: 'destructive', labelKey: 'status.error' },
  info: { variant: 'info', labelKey: 'status.info' },
  neutral: { variant: 'neutral', labelKey: 'status.neutral' },
  unknown: { variant: 'neutral', labelKey: 'status.unknown' },
} as const

export interface StatusBadgeProps extends Omit<ComponentProps<'span'>, 'children'> {
  status: StatusKind
  /** Visible text. Defaults to the status name; pass "Online", "Failed" and so on. */
  label?: string
}

/**
 * A square of color and the status in words, always both. The words carry the meaning; the
 * color is a second, redundant cue, so a status reads the same in grayscale, for color blind
 * users and in forced colors mode (WCAG 1.4.1). The square is drawn by Badge and is not part of
 * the accessible text.
 */
export function StatusBadge({ status, label, ...props }: StatusBadgeProps) {
  const { variant, labelKey } = config[status]
  return (
    <Badge variant={variant} data-status={status} {...props}>
      <span>{label ?? t(labelKey)}</span>
    </Badge>
  )
}
