import type { LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

export interface EmptyStateProps {
  title: string
  description?: ReactNode
  icon?: LucideIcon
  /** One primary call to action (docs/ui-page-inventory.md, section 5). */
  action?: ReactNode
  className?: string
}

/**
 * A plain icon, a short title, one sentence, one action: what is missing and what to do. It
 * stands where a list would be, so it is bounded like one: a rule above and below, no box.
 */
export function EmptyState({ title, description, icon: Icon, action, className }: EmptyStateProps) {
  return (
    <div
      className={cn(
        'flex flex-col items-center gap-2 border-y border-border px-6 py-12 text-center',
        className,
      )}
    >
      {Icon ? (
        <Icon className="mb-1 size-6 text-muted-foreground" strokeWidth={1.75} aria-hidden="true" />
      ) : null}
      <h2 className="text-lg font-semibold">{title}</h2>
      {description ? <p className="max-w-md text-sm text-muted-foreground">{description}</p> : null}
      {action ? <div className="mt-2">{action}</div> : null}
    </div>
  )
}
