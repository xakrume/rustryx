import { cva, type VariantProps } from 'class-variance-authority'
import type { ComponentProps } from 'react'
import { cn } from '@/lib/utils'

/**
 * A small square of color and plain words: no edge, no fill, no pill. The square is drawn by
 * the badge itself (a pseudo element, so it is never read out and every caller gets it); the
 * words are ink, so they read on any surface. The square is a graphic: its token is checked
 * at 3:1 on the page, a panel, the dock and a menu. The size and the weight are fixed here,
 * because a badge may sit inside a heading; the face is the caller's (some pass the code face).
 * A caller that passes its own icon gets no square: the icon takes the variant's color instead,
 * so a badge never carries two marks.
 */
export const badgeVariants = cva(
  'inline-flex items-center gap-1.5 text-[0.8125rem] leading-5 font-normal whitespace-nowrap text-foreground before:size-2 before:shrink-0 before:content-[""] has-[svg]:before:hidden [&_svg]:size-3.5 [&_svg]:shrink-0',
  {
    variants: {
      variant: {
        neutral: 'before:bg-muted-foreground [&_svg]:text-muted-foreground',
        success: 'before:bg-success [&_svg]:text-success',
        warning: 'before:bg-warning [&_svg]:text-warning',
        destructive: 'before:bg-destructive [&_svg]:text-destructive',
        info: 'before:bg-info [&_svg]:text-info',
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
