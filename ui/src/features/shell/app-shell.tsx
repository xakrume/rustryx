import { Outlet, useLocation } from '@tanstack/react-router'
import { useEffect, useState } from 'react'
import { Sheet, SheetContent, SheetDescription, SheetTitle } from '@/components/ui/sheet'
import { TooltipProvider } from '@/components/ui/tooltip'
import { ProtectedRoute } from '@/features/auth/protected-route'
import { SessionWatcher } from '@/features/auth/session-watcher'
import { t } from '@/i18n'
import { cn } from '@/lib/utils'
import { Banners } from './banners'
import { BrandMark } from './brand-mark'
import { CommandPaletteProvider } from './command-palette'
import { SidebarNav } from './sidebar-nav'
import { TopBar } from './topbar'
import { useSidebarState } from './use-sidebar-state'

/**
 * Layout of every signed-in (or anonymous browsing) page: a persistent sidebar from 768px up
 * (collapsible to an icon rail), a drawer below that, a top bar, banners, and ONE scroll area
 * (<main>), so the page behind a dialog has nothing of its own to scroll.
 *
 * The sidebar and the drawer sit on the page color and are told from the page by a rule on
 * their edge. The brand above the navigation (a signal square and the name in the display
 * face) is decoration in the sidebar, where the document title names the product, and the
 * title of the drawer.
 *
 * <main id="main-content" tabIndex={-1}> is the skip link target and the fallback of the focus
 * management after a route change (RouteFocusManager).
 */
export function AppShell() {
  const { collapsed, toggle } = useSidebarState()
  const [drawerOpen, setDrawerOpen] = useState(false)
  const pathname = useLocation({ select: (l) => l.pathname })

  // A link inside the drawer closes it, and so does any other navigation.
  useEffect(() => {
    setDrawerOpen(false)
  }, [pathname])

  return (
    // TooltipProvider stays in the shell so @floating-ui is not part of the login entry.
    <TooltipProvider delayDuration={300}>
      <CommandPaletteProvider>
        <div className="flex h-dvh bg-background">
          <aside
            className="hidden shrink-0 flex-col border-r border-border bg-background transition-[width] duration-300 ease-standard md:flex"
            style={{ width: collapsed ? 'var(--sidebar-w-collapsed)' : 'var(--sidebar-w)' }}
          >
            <div
              aria-hidden="true"
              className={cn(
                'flex h-(--topbar-h) shrink-0 items-center gap-2',
                collapsed ? 'justify-center' : 'px-5',
              )}
            >
              <BrandMark className="size-3.5" />
              {collapsed ? null : (
                <span className="font-display text-3xl leading-none font-extrabold tracking-[0.01em] whitespace-nowrap">
                  {t('common.appName')}
                </span>
              )}
            </div>
            <div className="min-h-0 flex-1">
              <SidebarNav collapsed={collapsed} onToggleCollapsed={toggle} />
            </div>
          </aside>
          <div className="flex min-w-0 flex-1 flex-col">
            <TopBar onOpenMenu={() => setDrawerOpen(true)} />
            <Banners />
            <main
              id="main-content"
              tabIndex={-1}
              className="min-h-0 flex-1 overflow-y-auto outline-none"
            >
              <div className="mx-auto w-full max-w-[90rem] px-4 py-6 md:px-8 md:py-8">
                <ProtectedRoute>
                  <Outlet />
                </ProtectedRoute>
              </div>
            </main>
          </div>
        </div>
        <Sheet open={drawerOpen} onOpenChange={setDrawerOpen}>
          <SheetContent side="left" className="bg-background!" hideCloseButton={false}>
            {/* The ! marks win over the dialog title's own size, weight and tracking: cn() does
                not merge classes. */}
            <SheetTitle className="flex items-center gap-2 px-5 pt-5 pb-3 font-display text-3xl! leading-none! font-extrabold! tracking-[0.01em]!">
              <BrandMark className="size-3.5" />
              {t('common.appName')}
            </SheetTitle>
            <SheetDescription className="sr-only">{t('a11y.mainNavigation')}</SheetDescription>
            <div className="min-h-0 flex-1">
              <SidebarNav onNavigate={() => setDrawerOpen(false)} />
            </div>
          </SheetContent>
        </Sheet>
        <SessionWatcher />
      </CommandPaletteProvider>
    </TooltipProvider>
  )
}
