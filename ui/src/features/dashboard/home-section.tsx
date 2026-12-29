import { useId, type ReactNode } from 'react'
import { t } from '@/i18n'

export interface HomeSectionProps {
  title: string
  /** What stands at the end of the heading line: a link to the full page or a short note. */
  aside?: ReactNode
  children: ReactNode
}

/** A titled part of the home page. It has no frame: distance and rules separate the parts. */
export function HomeSection({ title, aside, children }: HomeSectionProps) {
  const headingId = useId()
  return (
    <section aria-labelledby={headingId} className="flex min-w-0 flex-col gap-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id={headingId} className="text-base leading-6 font-semibold">
          {title}
        </h2>
        {aside}
      </div>
      {children}
    </section>
  )
}

/** Stands in for a part whose data the server could not read: not the same as having no data. */
export function UnavailableSection({ title }: { title: string }) {
  return (
    <HomeSection title={title}>
      <p className="text-muted-foreground">{t('home.widgetFailed')}</p>
    </HomeSection>
  )
}

/** Rows between rules. A row is 40px high and grows when its content wraps on a narrow screen. */
export function RuledList({ children }: { children: ReactNode }) {
  return <ul className="divide-y divide-border border-y border-border">{children}</ul>
}

export function RuledRow({ children }: { children: ReactNode }) {
  return <li className="flex min-h-10 flex-wrap items-center gap-x-4 py-2">{children}</li>
}
