import type { components } from './schema'

type RepositoryView = components['schemas']['RepositoryView']

/** The fields of a repository the server sends to an administrator only, all of them or none. */
export const REPOSITORY_SETTINGS = [
  'blob_store_id',
  'quota_bytes',
  'cleanup_policy_ids',
  'routing_rule_id',
  'proxy',
  'group',
  'format_config',
  'blob_store',
  'cleanup_policies',
  'routing_rule',
] as const satisfies readonly (keyof RepositoryView)[]

type SettingsKey = (typeof REPOSITORY_SETTINGS)[number]

/** A repository as an administrator reads it. In it `null` means "not set", never "hidden". */
export type RepositoryWithSettings = RepositoryView & Required<Pick<RepositoryView, SettingsKey>>

/** True when the server sent the settings. `blob_store` stands for all: it is never `null`. */
export function hasSettings(repo: RepositoryView): repo is RepositoryWithSettings {
  return repo.blob_store !== undefined
}
