import { cn } from '@/lib/utils'

/**
 * The product mark: a plain square in the signal color. Decorative: the product name is always
 * next to it as text, or the page title already carries it.
 */
export function BrandMark({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 16 16"
      aria-hidden="true"
      focusable="false"
      className={cn('shrink-0', className)}
    >
      <rect width="16" height="16" className="fill-signal" />
    </svg>
  )
}
