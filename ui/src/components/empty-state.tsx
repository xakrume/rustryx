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

/** Text first, one action, no illustration: the page says what is missing and what to do. */
export function EmptyState({ title, description, icon: Icon, action, className }: EmptyStateProps) {
  return (
    <div
      className={cn(
        'flex flex-col items-center gap-2 rounded-xl border border-border bg-card px-6 py-12 text-center',
        className,
      )}
    >
      {Icon ? (
        <span className="mb-2 flex size-11 items-center justify-center rounded-lg border border-border bg-muted text-muted-foreground">
          <Icon className="size-5" strokeWidth={1.75} aria-hidden="true" />
        </span>
      ) : null}
      <h2 className="text-base font-semibold">{title}</h2>
      {description ? <p className="max-w-md text-sm text-muted-foreground">{description}</p> : null}
      {action ? <div className="mt-2">{action}</div> : null}
    </div>
  )
}
