import { Slot } from '@radix-ui/react-slot'
import { cva, type VariantProps } from 'class-variance-authority'
import { Loader2 } from 'lucide-react'
import type { ComponentProps } from 'react'
import { cn } from '@/lib/utils'

/**
 * A 6px corner and no shadow. The primary action is ink: the accent fill, which is the text
 * color, with the page color on it. The everyday button (outline) has no fill and a hairline
 * edge, which is decoration: its text names it. A link button is ink too, so it is always
 * underlined. Hover only changes the fill or its strength: a transform on hover shifts layout
 * under the pointer, and a brightness filter does nothing to a near black fill.
 * Height comes from --control-h, so density and the 44px touch minimum apply everywhere.
 * The pointer cursor is explicit: Tailwind 4 does not set it on buttons.
 */
export const buttonVariants = cva(
  'inline-flex shrink-0 cursor-pointer items-center justify-center gap-1.5 whitespace-nowrap rounded-md text-sm transition-[background-color,filter,border-color,color] duration-150 ease-standard active:brightness-95 disabled:pointer-events-none disabled:opacity-40 aria-busy:opacity-100! [&_svg]:pointer-events-none [&_svg]:size-4 [&_svg]:shrink-0',
  {
    variants: {
      variant: {
        default: 'bg-accent font-semibold text-on-accent hover:bg-accent/85',
        secondary:
          'bg-secondary font-medium text-on-secondary hover:brightness-95 dark:hover:brightness-125',
        outline:
          'border border-border font-medium text-foreground hover:bg-foreground/[0.06] dark:hover:bg-foreground/10',
        ghost: 'font-medium text-foreground hover:bg-foreground/[0.06] dark:hover:bg-foreground/10',
        destructive:
          'bg-destructive font-semibold text-on-destructive hover:brightness-[0.92] dark:hover:brightness-110',
        link: 'rounded-sm px-0 font-medium text-link underline underline-offset-4 hover:decoration-2 active:brightness-100',
      },
      size: {
        default: 'h-(--control-h) px-3',
        sm: 'h-[calc(var(--control-h)-0.25rem)] px-2.5 text-[0.8125rem]',
        icon: 'size-(--control-h)',
      },
    },
    defaultVariants: { variant: 'default', size: 'default' },
  },
)

export interface ButtonProps extends ComponentProps<'button'>, VariantProps<typeof buttonVariants> {
  asChild?: boolean
  /** Shows a spinner and blocks clicks. The label stays so the button does not change width. */
  loading?: boolean
}

export function Button({
  className,
  variant,
  size,
  asChild = false,
  loading = false,
  disabled,
  children,
  type = 'button',
  ...props
}: ButtonProps) {
  const classes = cn(buttonVariants({ variant, size }), className)
  if (asChild) {
    return (
      <Slot className={classes} {...props}>
        {children}
      </Slot>
    )
  }
  return (
    <button
      type={type}
      className={classes}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...props}
    >
      {loading ? <Loader2 className="animate-spin-slow" aria-hidden="true" /> : null}
      {children}
    </button>
  )
}
