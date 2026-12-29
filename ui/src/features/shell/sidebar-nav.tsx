import { Link, useLocation } from '@tanstack/react-router'
import { ChevronDown, PanelLeftClose, PanelLeftOpen } from 'lucide-react'
import { useEffect, useState, type KeyboardEvent } from 'react'
import { Button } from '@/components/ui/button'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { satisfies } from '@/features/auth/permissions'
import { usePermissions } from '@/features/auth/use-permissions'
import { t } from '@/i18n'
import { cn } from '@/lib/utils'
import { NAV_SECTIONS, type NavItem, type NavSection } from './nav-config'

export interface SidebarNavProps {
  /** Icon rail: labels hidden (kept as accessible names and tooltips). */
  collapsed?: boolean
  /** Called after a link was followed, so the mobile drawer can close itself. */
  onNavigate?: () => void
  /** Present on desktop: renders the collapse toggle at the bottom. */
  onToggleCollapsed?: () => void
}

function NavLink({
  item,
  collapsed,
  onNavigate,
}: {
  item: NavItem
  collapsed: boolean
  onNavigate?: () => void
}) {
  const Icon = item.icon
  const label = t(item.labelKey)
  const link = (
    <Link
      to={item.to}
      activeOptions={{ exact: item.exact === true }}
      aria-label={collapsed ? label : undefined}
      onClick={onNavigate}
      // The current page is an inverted block: ink fill, page colored text, heavier weight, and
      // aria-current for assistive technology, so it never rests on color alone. The fill is
      // marked ! so that hovering the current item cannot swap it for the hover fill.
      className="group relative flex min-h-(--control-h) items-center gap-2 rounded-sm px-2.5 text-sm text-foreground transition-colors duration-150 hover:bg-muted data-[status=active]:bg-primary! data-[status=active]:font-semibold data-[status=active]:text-on-primary!"
      activeProps={{ 'aria-current': 'page' }}
    >
      <Icon
        className="size-4 shrink-0 text-muted-foreground group-data-[status=active]:text-on-primary!"
        aria-hidden="true"
      />
      {collapsed ? null : <span className="truncate">{label}</span>}
    </Link>
  )
  if (!collapsed) return <li>{link}</li>
  return (
    <li>
      <Tooltip>
        <TooltipTrigger asChild>{link}</TooltipTrigger>
        <TooltipContent side="right">{label}</TooltipContent>
      </Tooltip>
    </li>
  )
}

function Section({
  section,
  items,
  collapsed,
  spaced,
  onNavigate,
}: {
  section: NavSection
  items: readonly NavItem[]
  collapsed: boolean
  /** Twice the usual distance above: plain links and the collapsible groups are two lists. */
  spaced: boolean
  onNavigate?: () => void
}) {
  const pathname = useLocation({ select: (l) => l.pathname })
  const containsActive = items.some((item) =>
    item.exact ? pathname === item.to : pathname === item.to || pathname.startsWith(`${item.to}/`),
  )
  // Administration groups start collapsed unless the current page is inside them: the list
  // stays short on a laptop screen, and a group opens itself when the user navigates into it.
  const [open, setOpen] = useState(!section.collapsible || containsActive)
  useEffect(() => {
    if (containsActive) setOpen(true)
  }, [containsActive])
  const listId = `nav-${section.id}`
  const heading = section.labelKey ? t(section.labelKey) : null
  const showItems = collapsed || !section.collapsible || open
  return (
    <div
      className={cn(
        collapsed && heading && 'border-t border-border pt-3',
        !collapsed && spaced && 'mt-2',
      )}
    >
      {heading && !collapsed ? (
        section.collapsible ? (
          <h2>
            <button
              type="button"
              aria-expanded={open}
              aria-controls={listId}
              onClick={() => setOpen((v) => !v)}
              className="flex min-h-8 w-full items-center justify-between rounded-sm px-2.5 text-xs font-semibold text-muted-foreground hover:bg-muted hover:text-foreground"
            >
              <span>{heading}</span>
              <ChevronDown
                className={cn('size-3.5 transition-transform duration-200', !open && '-rotate-90')}
                aria-hidden="true"
              />
            </button>
          </h2>
        ) : (
          <h2 className="px-2.5 pb-1 text-xs font-semibold text-muted-foreground">{heading}</h2>
        )
      ) : null}
      {showItems ? (
        <ul id={listId} className={cn('m-0 flex list-none flex-col p-0', collapsed && 'gap-0.5')}>
          {items.map((item) => (
            <NavLink key={item.id} item={item} collapsed={collapsed} onNavigate={onNavigate} />
          ))}
        </ul>
      ) : null}
    </div>
  )
}

/**
 * Sidebar navigation: the sections of the page inventory, filtered by what `/me` says the
 * user may open (hidden, not disabled). Every item is a real link, reachable with Tab; Up,
 * Down, Home and End additionally move between items, so a long list does not cost a dozen
 * Tab presses. Collapsed to an icon rail the labels stay as accessible names and tooltips.
 */
export function SidebarNav({ collapsed = false, onNavigate, onToggleCollapsed }: SidebarNavProps) {
  const permissions = usePermissions()
  const sections = NAV_SECTIONS.map((section) => ({
    section,
    items: section.items.filter((item) => !item.need || satisfies(item.need, permissions)),
  })).filter((entry) => entry.items.length > 0)

  function onKeyDown(event: KeyboardEvent<HTMLElement>): void {
    if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) return
    const focusables = Array.from(
      event.currentTarget.querySelectorAll<HTMLElement>('a[href], button'),
    )
    const index = focusables.indexOf(document.activeElement as HTMLElement)
    if (index < 0) return
    event.preventDefault()
    const next =
      event.key === 'Home'
        ? 0
        : event.key === 'End'
          ? focusables.length - 1
          : Math.max(
              0,
              Math.min(focusables.length - 1, index + (event.key === 'ArrowDown' ? 1 : -1)),
            )
    focusables[next]?.focus()
  }

  return (
    <div className="flex h-full flex-col">
      {/* The key handler only adds arrow navigation between the real links inside; every link is
          still reachable with Tab, so the landmark itself is not an interactive widget. */}
      {/* eslint-disable-next-line jsx-a11y/no-noninteractive-element-interactions -- see above */}
      <nav
        aria-label={t('a11y.mainNavigation')}
        onKeyDown={onKeyDown}
        className={cn(
          'flex min-h-0 flex-1 flex-col overflow-y-auto px-3 py-2',
          collapsed ? 'gap-3' : 'gap-2',
        )}
      >
        {sections.map(({ section, items }, index) => (
          <Section
            key={section.id}
            section={section}
            items={items}
            collapsed={collapsed}
            spaced={index > 0 && sections[index - 1]?.section.collapsible !== section.collapsible}
            onNavigate={onNavigate}
          />
        ))}
      </nav>
      {onToggleCollapsed ? (
        <div className="border-t border-border px-3 py-2">
          <Button
            variant="ghost"
            className="w-full justify-start rounded-sm! px-2.5! font-normal! text-muted-foreground!"
            size={collapsed ? 'icon' : 'default'}
            aria-label={collapsed ? t('nav.expand') : t('nav.collapse')}
            aria-expanded={!collapsed}
            onClick={onToggleCollapsed}
          >
            {collapsed ? (
              <PanelLeftOpen aria-hidden="true" />
            ) : (
              <PanelLeftClose aria-hidden="true" />
            )}
            {collapsed ? null : <span>{t('nav.collapse')}</span>}
          </Button>
        </div>
      ) : null}
    </div>
  )
}
