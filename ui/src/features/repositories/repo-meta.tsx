import { StatusBadge } from '@/components/status-badge'
import { t } from '@/i18n'
import { cn } from '@/lib/utils'
import type { RepositoryView } from './api'

const KNOWN_FORMATS = ['maven2', 'npm', 'pypi', 'docker', 'oci', 'helm', 'raw', 'pub'] as const
type KnownFormat = (typeof KNOWN_FORMATS)[number]

const isKnownFormat = (format: string): format is KnownFormat =>
  (KNOWN_FORMATS as readonly string[]).includes(format)

/** Display name of a format. An unknown label (a format added later) is shown as it is sent. */
export function formatLabel(format: string): string {
  return isKnownFormat(format) ? t(`repos.format.${format}`) : format
}

/**
 * The one place that gives a format its color: the fill of a square, a bar or a map block, and
 * the fill with its text color for a block that carries text. Complete literal class names, so
 * the stylesheet build finds every one of them. The numbers follow the token set: 1 steel blue,
 * 2 sea green, 3 brick, 4 oxblood, 5 mustard, 6 crate brown, 7 slate violet, 8 graphite.
 */
const FORMAT_FILL: Record<KnownFormat, string> = {
  docker: 'bg-format-1',
  helm: 'bg-format-2',
  maven2: 'bg-format-3',
  npm: 'bg-format-4',
  pypi: 'bg-format-5',
  pub: 'bg-format-6',
  oci: 'bg-format-7',
  raw: 'bg-format-8',
}

const FORMAT_BLOCK: Record<KnownFormat, string> = {
  docker: 'bg-format-1 text-on-format',
  helm: 'bg-format-2 text-on-format',
  maven2: 'bg-format-3 text-on-format',
  npm: 'bg-format-4 text-on-format',
  pypi: 'bg-format-5 text-on-format',
  pub: 'bg-format-6 text-on-format',
  oci: 'bg-format-7 text-on-format',
  raw: 'bg-format-8 text-on-format',
}

/** A format without a color of its own (one added later) is drawn in the neutral ink. */
const UNKNOWN_FORMAT_FILL = 'bg-primary'
const UNKNOWN_FORMAT_BLOCK = 'bg-primary text-on-primary'

/** Background class of a format: for squares and bars. */
export function formatFillClass(format: string): string {
  return isKnownFormat(format) ? FORMAT_FILL[format] : UNKNOWN_FORMAT_FILL
}

/** Background and text classes of a format: for a filled block with text on it. */
export function formatBlockClass(format: string): string {
  return isKnownFormat(format) ? FORMAT_BLOCK[format] : UNKNOWN_FORMAT_BLOCK
}

/** The small color square of a format. Decoration: the label next to it names the format. */
export function FormatSwatch({ format, className }: { format: string; className?: string }) {
  return (
    <span
      aria-hidden="true"
      className={cn('inline-block size-2.5 shrink-0', formatFillClass(format), className)}
    />
  )
}

/**
 * The format: its color square and its name. It is set like the shared Badge (a square and plain
 * words, no frame), with the square in the format's own color.
 */
export function FormatBadge({ format }: { format: string }) {
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap">
      <FormatSwatch format={format} />
      {formatLabel(format)}
    </span>
  )
}

/** Hosted, proxy or group, as a plain word in the quiet text color. */
export function RepoTypeBadge({ type }: { type: RepositoryView['repo_type'] }) {
  return <span className="whitespace-nowrap text-muted-foreground">{t(`repos.type.${type}`)}</span>
}

export function OnlineBadge({ online }: { online: boolean }) {
  return online ? (
    <StatusBadge status="ok" label={t('status.online')} />
  ) : (
    <StatusBadge status="warning" label={t('status.offline')} />
  )
}

const UPSTREAM_STATES = ['ok', 'degraded', 'blocked', 'auto_blocked', 'unknown'] as const
type UpstreamState = (typeof UPSTREAM_STATES)[number]

const UPSTREAM_STATUS: Record<UpstreamState, 'ok' | 'warning' | 'error' | 'unknown'> = {
  ok: 'ok',
  degraded: 'warning',
  blocked: 'warning',
  auto_blocked: 'error',
  unknown: 'unknown',
}

/** A state this client does not know (one added later) reads as unknown. */
function upstreamState(state: string): UpstreamState {
  return (UPSTREAM_STATES as readonly string[]).includes(state)
    ? (state as UpstreamState)
    : 'unknown'
}

export function UpstreamBadge({ state }: { state: string }) {
  const key = upstreamState(state)
  return <StatusBadge status={UPSTREAM_STATUS[key]} label={t(`repos.upstream.${key}`)} />
}

/** One thing that is not as it should be on a repository, in words. */
export interface RepositoryProblem {
  key: 'offline' | 'upstream'
  label: string
  /** `unknown` is not a fault: the upstream was not checked yet. It is said, not flagged. */
  tone: 'warning' | 'error' | 'unknown'
}

/**
 * One signal color for every word that asks for attention (the token is proven as text on the
 * page, a panel and the dock); what is merely not known stays quiet.
 */
const PROBLEM_TEXT: Record<RepositoryProblem['tone'], string> = {
  warning: 'font-semibold text-signal-text',
  error: 'font-semibold text-signal-text',
  unknown: 'text-muted-foreground',
}

type RepositoryState = Pick<RepositoryView, 'online' | 'upstream'>

/**
 * Everything the list, the map and their accessible names say about the state of a repository:
 * offline, and an upstream that is not reachable as it should be. Empty for a healthy one.
 */
export function repositoryProblems(repo: RepositoryState): RepositoryProblem[] {
  const offline: RepositoryProblem[] = repo.online
    ? []
    : [{ key: 'offline', label: t('status.offline'), tone: 'warning' }]
  const state = repo.upstream ? upstreamState(repo.upstream.state) : 'ok'
  const tone = UPSTREAM_STATUS[state]
  const upstream: RepositoryProblem[] =
    tone === 'ok' ? [] : [{ key: 'upstream', label: t(`repos.upstream.${state}`), tone }]
  return [...offline, ...upstream]
}

/** True when the repository is offline or its upstream is degraded or blocked. */
export function needsAttention(repo: RepositoryState): boolean {
  return repositoryProblems(repo).some((problem) => problem.tone !== 'unknown')
}

/** The problems of a repository as plain colored words. Renders nothing for a healthy one. */
export function ProblemWords({ repo, className }: { repo: RepositoryState; className?: string }) {
  const problems = repositoryProblems(repo)
  if (problems.length === 0) return null
  return (
    <>
      {problems.map((problem) => (
        <span
          key={problem.key}
          className={cn('whitespace-nowrap', PROBLEM_TEXT[problem.tone], className)}
        >
          {problem.label}
        </span>
      ))}
    </>
  )
}
