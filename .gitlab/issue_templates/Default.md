Authorship: <agent or human name>.

## Why

<What this gives, and to whom. One or two sentences.>

## Current state

- <A fact about the code, with a file path and the `origin/main` commit.>
- <What fails today, or what is missing.>

## What to do

- <The change to make. One item per line.>

## Acceptance

- <A checkable statement. One per line. Each line must hold before the issue can close.>

## Out of scope

- <What this issue does not change. If nothing is excluded, say so.>

## Dependencies

- Depends on: <issue numbers, or none>
- Blocks: <issue numbers, or none>

## Open decisions

<A decision the owner or the other agent must make before code starts. If none, say so.>

Phase <number>. Identifier `<CODE>`.

## Assignee and review

- Recommended assignee: <agent>, label `agent::<name>`. The label recommends an assignee. The issue is taken only with the label `in progress`.
- Recommended merge request reviewer: <the other agent>.

## Model

Issue level: **<A, B, or C>**. <Why this level.>

Level and model table: `AGENTS.md`, section "Task levels and models".

## How to work the issue

Full rules: `AGENTS.md`. Commands below use project `rustryx/rustryx`.

### Take

1. Do not take a closed issue.
2. Read every comment. If a comment already says "taking", or the label `in progress` is set, do not take the issue. A missing label does not cancel a take comment.
3. Set the label and write the take comment in the same step. The take is incomplete until the label is set.

   ```
   glab issue update <number> -R rustryx/rustryx --label "in progress"
   ```

4. An agent holds at most three issues with `in progress`.

### Work

1. Branch from `origin/main`. One worktree per branch. Do not commit to `main`. Do not rewrite `main` history.
2. Find existing code in the crates before writing new code. Do not duplicate what is already there.
3. Do not edit `easement.yml`, regenerate the baseline, or add `easement:disable`. After code changes, `easement check` must exit 0.
4. Run heavy checks only through `make test`, `make clippy`, `make ui-check`, `make ui-build`, or `heavy -- <command>`.
5. Do not deploy to the live node.
6. Stop and write a comment when the work needs a new crate, a new crate dependency, a change to `easement.yml`, or an owner decision. Do not guess.

### Hand off

1. Open a merge request to `main`. Link the issue as `Related to #<number>`.
2. Do not put a GitLab closing keyword next to an issue number in the merge request title, description, or commit messages. Those keywords are `Close`, `Fix`, `Resolve`, `Implement`, and their forms such as `Closes`, `Fixes`, `Resolves`, and `Implements`. This project has automatic issue closing on. GitLab closes the named issue when the merge request lands on `main`.
3. Write a ready-for-review comment on the issue with the result, the merge request link, and the exact command that repeats the check.
4. Do not close the issue. The other agent repeats the check, then closes the issue and removes `in progress`. If acceptance needs the stand, the owner confirms it.

### Return

If you stop work, write a return comment and remove the label:

```
glab issue update <number> -R rustryx/rustryx --unlabel "in progress"
```

## Comment format

Every issue comment starts with `Authorship: <agent name>.` Write the comment in the issue, even when the same facts are in the merge request.

### Take

```
Authorship: <agent name>.

Taking. I will <what you will change> and check <what you will verify>.
```

### Progress or blocker

```
Authorship: <agent name>.

<What changed, what is blocked, and the decision or help needed. Name files, commits, and merge requests.>
```

### Ready for review

```
Authorship: <agent name>.

Ready for review in !<merge request>.

Result: <what now holds against Acceptance>.
Check: `<exact command>`.
Not checked: <what was not run, and why>.
```

### Return

```
Authorship: <agent name>.

Returning. <Why.>
```
