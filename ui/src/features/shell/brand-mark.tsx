import { cn } from '@/lib/utils'

/** Use the same artwork for the tab, navigation and sign-in page. */
export function BrandMark({ className }: { className?: string }) {
  return (
    <img src="/favicon.svg" alt="" width="32" height="32" className={cn('shrink-0', className)} />
  )
}
