# Rustryx identity

![Rustryx, self-hosted artifact registry](docs/images/rustryx.svg)

Rustryx is a registry for teams that operate their own infrastructure. Its
visual language comes from a shipping label: a recognizable sender, a precise
destination and a clear record of what arrived. A developer should be able to
tell which registry they are using and an operator should be able to tell how
recent the information is.

## Marks and artwork

![Rustryx on light](docs/images/wordmark-light.svg)
![Rustryx on dark](docs/images/wordmark-dark.svg)

- Use the [square R](ui/public/favicon.svg) for the browser tab, collapsed
  navigation and compact layouts. Minimum size: 16 px for the icon, 28 px in
  navigation. Keep the white letter and orange square together in both themes.
- Use the horizontal signature on [paper](docs/images/wordmark-light.svg) or
  [ink](docs/images/wordmark-dark.svg) for documents and presentations.
  Keep at least half a square of clear space around it. Do not stretch it,
  add a shadow or use the mark as an indicator of system health.
- Use the [wide banner](docs/images/rustryx.svg) for project introductions and
  the [portrait artwork](ui/public/registry.svg) for sign-in. The packages
  and routes are illustrations, not a topology or a live traffic display.
  Keep them away from tables, warnings and permission prompts.

## Interface

**Color.** Use white paper with `#17202A` ink in light mode. In dark mode,
use `#10151E` with `#ECEFF2` text and `#1A2230` for hover and secondary
surfaces. Primary actions use the foreground color, not the brand orange.
Use `#E8501A` / `#FF6A2E` for focus and attention graphics. Small text uses
the higher-contrast signal text tokens. Reserve red for failure or destruction
and green for confirmed success. Name each state in words.

**Type.** IBM Plex Sans 600 for titles (30 px desktop, 24 px compact) and
the navigation wordmark. Use 14 px body text and 12 px supporting labels.
Use system monospace with Fira Code fallback for hostnames, paths, digests
and request IDs. Align counts with tabular numerals and keep units visible.
No remote font requests.

**Layout.** On desktop, keep identity and the sign-in form in separate
columns. Under 1024 px, remove the artwork so the form comes first. In the
workspace use a persistent rail at 768 px and above, a drawer below, one
page title and one scroll area. Use thin dividers for grouping, no shadows
on data panels. A long repository name must not displace the actions.

## Operator trust

- Show the actual host at sign-in. Mark sample data before a user signs in
  and keep the demo label visible throughout the session.
- Label receipt time as receipt time, not measurement time. The summary polls
  once a minute while visible. Repository sizes use a separate request and
  timestamp. Manual refresh requests both.
- On a transient refresh failure, identify stale results. If size data cannot
  be fetched, use counts with an explicit explanation. Missing data is not zero.
- Respect permissions. Do not infer health from missing fields or imply a
  successful check when the caller cannot view its result.
- Explain recovery actions in plain language. Never claim guaranteed access,
  certification, availability or security without supporting evidence.

## Implementation and review

[Tokens](ui/src/styles/tokens.css) define the live palette.
[UI requirements](docs/ui-design-brief.md) and [architecture](docs/ui-architecture.md)
cover accessibility, navigation and implementation. Check the sign-in screen
and dashboard in both themes at 375, 768, 1024 and 1440 px. Verify keyboard
focus, refresh failure and recovery, then run `make ui-check` and `make ui-build`.
