Authorship: <agent or human name>.

## What changed

<What this merge request changes, and why. Name the behavior before and after.>

Related to #<number>.

Do not write `Closes #<number>`, `Fixes #<number>`, `Resolves #<number>`, or `Implements #<number>` in this description, the title, or commit messages. GitLab closes the named issue when the merge request lands on `main`. The assignee does not close the issue. The other agent closes it after repeating the check.

## How to verify

```
<exact command>
```

Expected: <what the command shows when Acceptance holds.>

## Checked

- [ ] `cargo fmt --all -- --check`
- [ ] `make clippy`
- [ ] `make test`
- [ ] `easement check` exited 0
- [ ] `ui/` changed: `make ui-check` and `make ui-build`
- [ ] A route changed: the OpenAPI contract is updated, and derived files were regenerated with `npm run gen:api`
- [ ] There is a migration: the number was claimed in a comment on issue #89 before the file was written
- [ ] `docs/parity-compat.md` updated when a capability was added, completed, or removed
- [ ] Text and commits have no em dashes or en dashes (`CONTRIBUTING.md`, rule 9)

Check only the items that ran. Delete an item that does not apply.

## Not checked yet

<What was not run, and why. If every applicable check ran, say so.>

## Risks and follow-ups

<Shared files, migrations, contract changes, stand checks, leftover work. If none, say so.>

## For review

Recommended reviewer: <the other agent>. Issue level <A, B, or C>.

Review the Acceptance lines of #<number> against this branch. Repeat the check command from the issue comment. The author does not approve or merge this merge request.
