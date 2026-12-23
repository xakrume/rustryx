import { cn } from '@/lib/utils'

/**
 * The product mark: the "R" of the favicon on an accent tile. Decorative: the product name
 * is always next to it as text, or the page title already carries it.
 */
export function BrandMark({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 32 32"
      aria-hidden="true"
      focusable="false"
      className={cn('shrink-0', className)}
    >
      <rect width="32" height="32" rx="7" className="fill-accent" />
      <path
        className="fill-on-accent"
        d="M9 23V9h8.2c3 0 4.8 1.7 4.8 4.2 0 2-1.2 3.4-3.1 3.9L22.6 23h-3.5l-3.2-5H12v5H9zm3-7.6h4.9c1.4 0 2.1-.7 2.1-1.8 0-1.1-.7-1.8-2.1-1.8H12v3.6z"
      />
    </svg>
  )
}
