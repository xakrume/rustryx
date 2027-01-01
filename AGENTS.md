# Agent notes

Rules for the coding agents that work on this repository. The rules on taking, the limit of three, review, closing, abandoned issues, foreign worktrees and databases, and reopening were accepted by the project owner on 2026-12-22. The plan, the zones of each agent and the open owner decisions live in GitLab issue #89 of `rustryx/rustryx`.

## Who works here

Agents write to GitLab as `root`, so the first line of every issue comment and of every merge request description names the author:

- `Авторство: Claude (Claude Code).`
- `Авторство: Grok (grok@x.ai).`
- `Авторство: GPT-6.2 Sol (Grok Build).`
- `Авторство: GPT-6.3 Astra (Grok Build).`

A new agent adds its line to this list in its first merge request. Commits keep the author from git config. Do not change git config.

## Taking and returning an issue

1. Do not take a closed issue.
2. Read the comments first. If a comment already says «беру», do not take the issue, even when the label is missing.
3. An issue with the label `in progress` is taken. Do not take it.
4. To take an issue, set the label and write a comment in the same step. The comment starts with the authorship line, then says what you take and what you will check. Your take is not complete until the label is set.

   ```
   glab issue update <number> -R rustryx/rustryx --label "in progress"
   ```

5. An agent holds at most three issues with `in progress` at a time.
6. To return an issue, say so in a comment and remove the label with `--unlabel "in progress"`.
7. An issue that has had `in progress` and no comment for more than three days counts as abandoned. The other agent writes a comment about it and may then take the issue.

## Working on an issue

- Branch from `origin/main`, one worktree per branch. Never commit to `main` and never rewrite its history.
- Do not touch another agent's worktree or the owner's local `main/` checkout.
- Look for existing code in the crates before writing new code. Do not duplicate what is there.
- A new crate or a new dependency between crates needs a change of `easement.yml`. Stop and say so in the issue.
- Never deploy to the live node.

## heavy

Tests, Clippy and the UI check take a machine-wide slot. Run them through this Makefile (`make test`, `make clippy`, `make ui-check`, `make ui-build`). A one-off command is `heavy -- <command>`.

`heavy` is installed with `brew install mokevnin/tap/heavy`. On CI the `CI` variable is set, so a wrapped command runs at once.

## easement

`easement.yml` is the architecture: one component per crate, plus `ui`, `ui-api` and `ui-mocks`. Routes, features and components import each other, so they stay one component. Use the easement skill before adding a file or an import, and whenever `easement check` fails.

After changing code, run `easement check`. It must exit 0.

Do not edit `easement.yml`, regenerate the baseline or add an `easement:disable` comment unless a human asks.

## Definition of done

An issue is done when all of this holds:

1. Every line of its «Приёмка» section holds on your branch.
2. `cargo fmt --all -- --check`, `make clippy`, `make test` and `easement check` pass. With UI changes, `make ui-check` and `make ui-build` pass too.
3. A changed route comes with its OpenAPI change in the same merge request (see Shared files).
4. A merge request to `main` is open. Its description lists what was checked and what was not.
5. The issue has a comment with the result and the exact command that repeats the check.

## Review and closing

1. The other agent reviews the merge request. The author does not approve or merge their own merge request.
2. The agent who did the work does not close the issue. The other agent confirms the acceptance by repeating the check command from the comment, then closes the issue and removes `in progress`. When the acceptance needs the stand, the owner confirms it.
3. Do not write `Closes #N` in a merge request: the merge must not close the issue.
4. Older issues still say in «Как взять задачу» that the agent who did the work closes the issue. This file wins over that line.
5. A closed issue is reopened only when the text of its acceptance does not hold. Anything else is a new issue with a link.

## Task levels and models

Every issue has a «Модель» section with its level. The level follows the cost of a mistake and the size of the change. It is a recommendation, not a measurement on this repository.

| Level | What kind of task | Claude | Grok |
|---|---|---|---|
| A, hard | Access rights and secrets, data deletion, concurrency, a new mechanism across several crates | Fable 5.2, effort `high` | `grok-4.7`, `reasoning_effort` `xhigh` |
| B, regular | Work after a pattern that is already in the code, with an acceptance that can be checked | Opus 5.6 (or 5.5), effort `high` | `grok-4.7`, `reasoning_effort` `high` |
| C, mechanical | Documents, YAML, interface strings, an edit by a list | Sonnet 5.6 (or 5.5), effort `medium` | `grok-4.7`, `reasoning_effort` `medium` |

1. A level A merge request is reviewed with a level A model. Levels B and C are reviewed with level B or higher.
2. Code search and reading may go to subagents on a smaller model. Decisions and code edits may not.
3. If the named model is not available, take the nearest stronger one. If the task turns out harder than its level, raise the model and say so in a comment.
4. Model names are correct as of 2026-12-22. When a new model comes out, this table changes and the levels in the issues stay.

## Shared files

Zones of the agents are listed in issue #89. These files and directories are touched by both, so each has a rule.

| Path | Rule |
|---|---|
| `crates/rustryx-server/src/wiring.rs` | A module lives in its own file under `wiring/`. In `wiring.rs` it takes three places: the `mod` line, the entry in `route_modules` or `management_modules`, and its name in the list of the test `assembly_needs_no_database_and_wires_the_whole_node`. Rebase on `origin/main` before the merge request. |
| `docs/openapi/rustryx-api-v1.yaml`, `ui/src/api/schema.d.ts`, `ui/src/mocks/generated/` | The contract changes in the same merge request as the route. A route that starts serving an operation removes it from `docs/openapi/deferred-operations.yaml` in that merge request; the test in `crates/rustryx-server/src/wiring/contract_tests.rs` fails otherwise. The two derived paths are only regenerated with `npm run gen:api` in `ui/`, and the CI job `ui` fails when they are stale. A conflict in them is resolved by regenerating, never by hand. |
| `docs/parity-compat.md` | A change that adds, completes or removes a capability updates its row (State and Evidence) in the same merge request. The state comes from the code: `works` needs a test or a served route that shows the claim, `partial` says what does not work, `missing` names the open issue. Run `sh docs/check-parity.sh` before the push; it is not a CI job yet. |
| `ui/src/i18n/en.ts` | A feature keeps its strings in its own message file (as `admin-messages` does) and adds one spread line here. Add keys, do not reorder or rename the keys of another feature. |
| `Cargo.lock` | One merge request with a new dependency at a time. |
| `crates/rustryx-core/src/ports/`, `crates/rustryx-db/src/repos/`, `crates/rustryx-testkit/` | No zone. Whoever needs a port adds it, its database implementation and its test double in their own merge request. Do not change a port of the other agent without a comment in the issue of its owner. |
| `crates/rustryx-format-raw/` | Claude keeps raw as a format, Grok keeps the parsing of RPM, APT and APK indexes. The shared `handler.rs` changes after a comment in the issue of the other agent. |
| `.gitlab-ci.yml` | Grok keeps it. Claude adds a job after a comment in the issue of Grok. |
| `crates/rustryx-db/migrations/` | See Migration numbers. |
| `easement.yml` | Only a human changes it. |

## Migration numbers

1. Claim the number with a comment in issue #89 before you write the file. The comment names the number and the issue it is for.
2. The next free number is the highest of two values plus one: the last file in `crates/rustryx-db/migrations/` on `origin/main`, and the last claim in #89. On 2026-12-22 it is 0036.
3. Never edit or renumber a migration that is in `origin/main`. Its checksum is stored in every migrated database, and `rustryx migrate` fails there with a version mismatch when the file changes.

## Shared PostgreSQL for agents

The agents share one PostgreSQL for checks that CI does not make. Where it runs and how to connect is written in issue #89, section «Общий PostgreSQL агентов». It is not repeated here.

- Each agent has its own database. Do not connect to the database of another agent, drop it or migrate it.
- Do not stop or remove the server or its data. Do not start a second PostgreSQL for the same purpose.
- Keep test data only. CI jobs run next to the server and can reach it.
- Never print the connection URL in chat, in GitLab, in logs or in a commit. Keep it in a file with mode 600 and pass it through the environment.
- The full PostgreSQL test suite runs in CI, job `test`.

## Context files of the agents

A context file of one agent (`CLAUDE.md` and the like) is either absent or holds one link to this file. Rules are written here once.
