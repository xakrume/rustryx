import { useRouter } from '@tanstack/react-router'
import { useEffect, useState } from 'react'
import { t } from '@/i18n'

const pageHeading = (): HTMLElement | null =>
  document.querySelector<HTMLElement>('[data-page-title]')

/**
 * Focuses the page heading and keeps focus there while the page is still arriving. Two waits can
 * follow a navigation: a lazily imported page has no heading yet, so focus is parked on <main>;
 * and a detail page replaces the generic heading it shows while loading by another element, which
 * drops the focus to <body>. Both hand focus to the new heading. It ends at the first change after
 * the user moved focus elsewhere, or when the returned function is called.
 */
function followHeading(main: HTMLElement | null): () => void {
  let target = pageHeading() ?? main
  target?.focus({ preventScroll: true })
  if (main === null) return () => {}

  const observer = new MutationObserver(() => {
    const active = document.activeElement
    if (active !== target && active !== document.body) {
      observer.disconnect()
      return
    }
    const waiting = target === main || target?.isConnected !== true
    const heading = pageHeading()
    if (!waiting || heading === null) return
    target = heading
    heading.focus({ preventScroll: true })
  })
  observer.observe(main, { childList: true, subtree: true })
  return () => observer.disconnect()
}

/**
 * Remembers where focus was when a navigation began, and whether the user pressed a key or a
 * pointer button since. Focus that moved without the user (a closing menu gives it back to its
 * button) does not count as "moved on"; a menu opened while the next page was loading does, and
 * taking focus from it would close it.
 */
function trackUserFocus() {
  let origin: Element | null = null
  let acted = false
  const onAction = () => {
    acted = true
  }
  document.addEventListener('pointerdown', onAction, true)
  document.addEventListener('keydown', onAction, true)
  return {
    navigationStarted: () => {
      origin = document.activeElement
      acted = false
    },
    movedOn: (main: HTMLElement | null): boolean => {
      const active = document.activeElement
      return acted && active !== origin && active !== document.body && active !== main
    },
    stop: () => {
      document.removeEventListener('pointerdown', onAction, true)
      document.removeEventListener('keydown', onAction, true)
    },
  }
}

/**
 * Focus management after navigation (WCAG 2.4.3). A single page app does not reload, so
 * without this a keyboard user keeps focus on the link that was just activated, which is now
 * detached or far from the new content, and a screen reader says nothing. After every route
 * change that alters the pathname (not a filter or sort edit in the query string, which must
 * not steal focus from the field being typed in) focus moves to the page's <h1>
 * (data-page-title, set by PageHeader), else to <main>, and the new title is announced. A heading
 * that appears or is replaced while the page loads gets the focus too (followHeading). Focus the
 * user moved while the page was loading stays where it is (trackUserFocus).
 */
export function RouteFocusManager() {
  const router = useRouter()
  const [announcement, setAnnouncement] = useState('')

  useEffect(() => {
    let stopFollowing = () => {}
    const userFocus = trackUserFocus()
    const unsubscribeStart = router.subscribe('onBeforeNavigate', (event) => {
      if (event.pathChanged) userFocus.navigationStarted()
    })
    const unsubscribeEnd = router.subscribe('onResolved', (event) => {
      // The first resolve is the initial page load: leave focus where the browser put it.
      if (!event.pathChanged || event.fromLocation === undefined) return
      requestAnimationFrame(() => {
        stopFollowing()
        const main = document.getElementById('main-content')
        if (!userFocus.movedOn(main)) stopFollowing = followHeading(main)
        const title = document.title.replace(/ - [^-]*$/, '')
        setAnnouncement(t('a11y.navigatedTo', { title }))
      })
    })
    return () => {
      unsubscribeStart()
      unsubscribeEnd()
      userFocus.stop()
      stopFollowing()
    }
  }, [router])

  return (
    <p role="status" aria-live="polite" className="sr-only">
      {announcement}
    </p>
  )
}
