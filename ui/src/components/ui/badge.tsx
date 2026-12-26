import { cva, type VariantProps } from 'class-variance-authority'
import type { ComponentProps } from 'react'
import { cn } from '@/lib/utils'

/**
 * A pill: tint, text and a faint edge of the same hue. The *-text token is checked at
 * 4.5:1 on its *-subtle background; the edge is decoration.
 */
export const badgeVariants = cva(
  'inline-flex items-center gap-1 rounded-full border px-2 text-xs leading-[1.125rem] font-medium whitespace-nowrap [&_svg]:size-3.5 [&_svg]:shrink-0',
  {
    variants: {
      variant: {
        neutral: 'border-border bg-muted text-foreground',
        success: 'border-success/25 bg-success-subtle text-success-text',
        warning: 'border-warning/30 bg-warning-subtle text-warning-text',
        destructive: 'border-destructive/25 bg-destructive-subtle text-destructive-text',
        info: 'border-info/25 bg-info-subtle text-info-text',
      },
    },
    defaultVariants: { variant: 'neutral' },
  },
)

export function Badge({
  className,
  variant,
  ...props
}: ComponentProps<'span'> & VariantProps<typeof badgeVariants>) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />
}
