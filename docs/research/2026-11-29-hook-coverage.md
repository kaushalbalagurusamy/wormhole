# Hook coverage: worktrees, shell edits, bypass tools, and the unbuilt limits

Status: spec for review. No code is changed here. Date: 2026-11-29.

Scope: issues #24 (edits outside the starting checkout skip every edit hook), #25 (shell edits bypass lease
checks) and #26 (bypass delegation can't cover Bash or Read). It also covers three unbuilt items from
`docs/design.md:208`, `docs/design.md:238-239` and `docs/slices/delegation-v1/spec.md:529-531`: rate limits,
a result posted when a contract closes on its time or step limit, and event-log retention.

Every `file:line` refers to commit `7c5707c` (origin/main when this was written). Other branches in flight are
moving `src/daemon/hooks.rs`, so check the lines again before implementing.

Claude Code behaviour is quoted from the official docs, fetched 2026-11-28: the hooks reference
(<https://code.claude.com/docs/en/hooks>, the current address of `docs.claude.com/en/docs/claude-code/hooks`)
and the permissions page (<https://code.claude.com/docs/en/permissions>). A summarising fetcher relayed the
quotes, so re-check a quote before relying on it in code. Behaviour the docs don't state is listed under
[Open questions](#open-questions), not assumed.

## Builds on the fix for #1

The first conflicting edit is denied once, keyed on the holder's token (branch `fix/1-deny-first-conflict`,
design posted 2026-11-28). Today the conflict warning reaches the model only after the edit (`docs/design.md:204`).
With the fix, the first `PreToolUse` attempt per (session, repo, path, holder's lease token) that the hub answers
`Held` for a non-protected path gets `permissionDecision: "deny"`. The reason is the warning, plus a line saying
that a retry goes ahead. Later attempts with the same key get today's `additionalContext` warning and no
decision, never `allow`. A new holder token denies afresh. Protected paths always deny. A stale hub fails open.
A delegation bypass never overrides a deny (`src/daemon/deleg.rs:656-659`).

This spec depends on that design in three places:

- **#24** decides which (repo, path) goes into that key. Today an edit in another worktree yields no path, so the
  deny-first check never runs.
- **#25** finds shell edits after they have run, so nothing can be denied first. Those paths take a separate
  after-the-fact path (below) that never touches the deny-first key.
- **#26** widens the `PreToolUse` matcher. `lease_check` still returns early for non-edit tools
  (`src/daemon/hooks.rs:402-405`), so deny-first stays limited to the edit tools.

## Who owns the files this touches

Sister branches have claimed these files. This spec names the claimant and doesn't propose a conflicting edit.
Implement each change below only after the claimant's branch has merged, or on top of it. "W1" means the branches
`fix/1-deny-first-conflict`, `fix/2-3-lease-release-stale-sessions` and `fix/23-long-messages`. "W2" means the
branch fixing #4, #5, #10, #13 and #14.

| File | Claimant and region | Changes this spec needs there |
|---|---|---|
| `src/daemon/hooks.rs` | W1: `lease_check` Held branch (#1) and `ensure_session` (#2/#3). W2: `take_inbox` (#4). | `tool_path` and `is_protected` (#24); the Bash branch of `pre_tool_use` and `record_activity` (#25) |
| `src/daemon/state.rs` | W1: the `Sess` fields. W2: `ack_due`. | One new `Sess` field for the Bash snapshot (#25) |
| `src/repo.rs` | W2: config readers (#13) | None. #24 reuses `repo::find` as it is. |
| `src/hub/mod.rs` | W2: `now()`, `Hub::new`, accept | The `Delegate` and `Send` handlers (rate limits), the sweep (retention) |
| `src/daemon/mod.rs` | W1: heartbeat, rehello. W2: connect, out-queue, `Ack`. | Gap notice on welcome (retention) |
| `src/install.rs`, `scripts/join.sh`, `src/daemon/deleg.rs`, `src/hub/store.rs` | unclaimed | As below |

## 1. Issue #24: edits outside the session's checkout

### What the code does

- On every hook, the session's repository is re-derived from that hook's `cwd`
  (`src/daemon/hooks.rs:193-194`, `236-250`), not fixed at `SessionStart`. `repo::find` walks up from `cwd` to
  the first `.git` (`src/repo.rs:15-53`).
- `tool_path` resolves the edited file with `repo::canonical_relative(root, cwd, file)` against that one root
  (`src/daemon/hooks.rs:307-318`). That function strips the canonical root as a prefix (`src/repo.rs:184`).
  A file outside the root returns `None`.
- `lease_check` then returns `{}` with no lease, no protection check and no notice
  (`src/daemon/hooks.rs:426-430`). `record_activity` returns early for an edit with no path
  (`src/daemon/hooks.rs:541-544`). Nothing reaches the hub, and the agent isn't told.
- The bypass path resolves against the same session root, on its own (`src/daemon/deleg.rs:505-513`, `531`,
  `569-574`). Under a contract, an edit outside the root gets no `allow`. That is the safe direction.

So the gap is narrower than the issue's title. It is an edit by **absolute path** into another checkout while the
hook's `cwd` stays in the first one. A session that moves into the other checkout (with `/cd`, or by entering a
worktree) is re-resolved on its next hook. The hooks docs state that "the `cwd` field in the hook's input JSON is
the worktree root after Claude enters a worktree". The docs don't say whether a Bash `cd` changes later hooks'
`cwd`; see the open questions.

Two cases:

1. **Sibling linked worktree** (`../repo-feature/src/x.rs`). It lies outside the root, so `None`: no check of any
   kind.
2. **Nested worktree** (`.worktrees/feature/src/x.rs`). It lies inside the root, so the relative path is
   `.worktrees/feature/src/x.rs`. That never matches a teammate's lease on `src/x.rs`. A `--protected` glob such as
   `**/.env*` still matches, because it starts with `**/`. A root-anchored glob would not.

A related gap that this spec doesn't fix: according to the permissions page, "`.claude/settings.local.json` loads
from the git repository root instead, even when you start Claude Code in a subdirectory". `join.sh` writes the
hooks only into the checkout it is given (`scripts/join.sh:100-115`). A session *started* in a linked worktree with
no settings file of its own may therefore get no wormhole hooks at all. Whether "repository root" means the
worktree's own root is not stated; it is an open question.

### Options

| Option | What it does | Gains | Costs |
|---|---|---|---|
| A. Resolve from the file | Call `repo::find` on the edited file's nearest existing ancestor. Accept the result when its `id` equals the session repo's `id`, and make the path relative to *that* root. | One change covers both cases: for a nested worktree, `find` stops at the nested `.git` file first (`src/repo.rs:17-19`) and reads the common config (`src/repo.rs:20-24`), so the id matches and the path is `src/x.rs`. | One more `.git` lookup per edit (file reads, no git process). Repos with no `origin` and no `wormhole.repoId` get `local:<dir name>` (`src/repo.rs:28-34`), which differs between worktrees, so they stay unmatched. |
| B. Strip known worktree roots | Read `<common>/worktrees/*/gitdir` to list every worktree, then strip whichever one contains the file. | Also works for repos with no `origin`. | More code. It duplicates what `find` already does. |
| C. Notice only | When an edit tool's path resolves to `None`, add "[wormhole] this edit is outside the session's repository and was not lease-checked". | Cheap. Ends the silence. | Doesn't check anything. |
| D. Hooks in every worktree | Have `join.sh` write settings into every worktree, or document "start sessions in the folder you edit". | Fixes sessions started in a worktree. | Doesn't fix absolute-path edits. New worktrees made later miss out. |

### Recommendation

**A plus C.** Make D a documentation line now.

- `tool_path` (`src/daemon/hooks.rs:307-330`): call `repo::find` on the edited file's nearest existing ancestor.
  Canonicalise that ancestor first, so a symlinked path finds the `.git` it really lives under. When the found
  `id` equals the session repo's `id`, return `(id, canonical_relative(found.root, cwd, file))`. The rule: **the
  path is relative to the file's own worktree root.** That covers the sibling case, and the nested case too, where
  today's prefix match would otherwise succeed with `.worktrees/f/...`.
- Fallback, so nothing that works today regresses: when the ids differ, **and** the file is under the session root,
  use today's resolution (`canonical_relative(session root, ...)`). This keeps submodules, vendored checkouts and
  nested worktrees of a no-origin repo (whose `local:<dir>` ids differ) lease-checked and protection-checked as
  they are now. When the ids differ and the file is outside the session root, return `None`.
- Every consumer then gets the same path: the lease check, the deny-first key from #1, the protection check, and
  activity.
- `is_protected` (`src/daemon/hooks.rs:332-344`) takes the case-sensitivity flag from the session root. It should
  take it from the root the path was resolved against. Pass that root along with the path.
- C: `lease_check` returns `{}` at `src/daemon/hooks.rs:428-430`. Instead, return the one-line notice in
  `additionalContext` there, for edit tools only, and only when the path is absolute or contains `..` (a relative
  path that fails is an existing error case).
- Bypass (`src/daemon/deleg.rs:569-574`) **stays on the session root** in this change. The result: a lease-checked
  edit in a sibling worktree still prompts under a contract. That is safe, but it may surprise a delegated session
  that works in a worktree. Widening `allow` to other worktrees is a decision for the owner (open question 1).
- Owners: the `tool_path` and `is_protected` hunks are in `hooks.rs`, which W1 and W2 have claimed (in other
  regions). Implement after they merge.

### Acceptance (tests first)

Add a test file `tests/worktree_paths.rs`. It uses the `tests/common` helpers (`net`, `hook`, `session_start`,
`pre_edit`, `decision`, `ctx`, and `warned` from W1's #1 branch) and creates linked worktrees by writing a `.git` file, `gitdir` and
`commondir` by hand (the repo code reads `.git` directly and never runs git).

1. `sibling_worktree_edit_is_lease_checked`: session B starts in checkout R. A holds `src/lib.rs`. B edits
   `<sibling worktree>/src/lib.rs` by absolute path. The first attempt is denied with A's warning (W1's
   deny-first), the retry carries the warning, and the hub's activity shows `edited src/lib.rs`.
2. `nested_worktree_edit_uses_worktree_relative_path`: the same, with the worktree at `R/.worktrees/f/`. The lease
   scope is `src/lib.rs`, not `.worktrees/f/src/lib.rs`.
3. `protected_path_in_sibling_worktree_is_refused`: with `--protected 'secrets/**'` (root-anchored), held by A,
   B's edit of `<sibling>/secrets/k` is denied.
4. `edit_in_unrelated_repo_gets_a_notice`: B edits a file in a repo with a different id. There is no lease, the
   `additionalContext` contains "not lease-checked", and there is no decision.
5. `bypass_does_not_extend_to_sibling_worktree`: under a full-bypass contract, a sibling-worktree edit gets no
   `allow` (this pins the conservative choice until the owner decides otherwise).
6. `local_repo_without_origin_sibling_gets_notice`: no origin, a sibling worktree. You get the notice from test 4,
   not a lease under the wrong id.
7. `local_repo_without_origin_nested_keeps_todays_path`: no origin, a nested worktree. The edit is lease-checked
   under today's path (`.worktrees/f/src/lib.rs`), so this pins the fallback.
8. `submodule_edit_keeps_todays_path`: a file inside a submodule (its own `.git`, a different id) under the session
   root is lease-checked as today.

## 2. Issue #25: shell edits get past lease checks

### What the code does

- `PostToolUse` already matches every tool (`src/install.rs:18`), so Bash calls reach `record_activity`. There,
  Bash is recorded only when the command starts with `git commit` or `git push`, by name, with no paths
  (`src/daemon/hooks.rs:552-568`). A `sed -i`, a heredoc, `git mv` or `git checkout --theirs` leaves no trace.
- `PreToolUse` matches only the edit tools (`src/install.rs:17`), so there is no "before" point for a Bash call.
  #26 supplies one.
- The hooks docs confirm the gap: "Claude Code doesn't run a `PostToolUse` hook matching `Edit|Write` when a
  `Bash` command or a process outside Claude Code rewrites the same file."
- The daemon never runs git (`src/repo.rs:2`).

### Options

| Option | How it finds changed paths | Gains | Costs |
|---|---|---|---|
| 1. Before/after snapshot around each Bash call | At `PreToolUse(Bash)`, record `git status --porcelain=v1 -z --untracked-files=all` plus size and mtime for each listed path. At `PostToolUse(Bash)`, do it again and diff. | Catches `sed -i` on clean or dirty files, `git mv` (rename), `git checkout --theirs`, and new untracked files. Attributes changes to the call that made them. | The daemon runs git for the first time: one process per Bash call, twice. It misses ignored files (often `.env`). Two sessions in one checkout running Bash at once can see each other's changes. It can't deny, because the edit has already happened. |
| 2. Parse the command before it runs | Recognise `sed -i FILE`, `> FILE`, `tee FILE`, `git mv A B`, `git checkout -- FILE` in `PreToolUse(Bash)`. | Can deny first, like an Edit. | Brittle: pipelines, `xargs`, scripts and interpreters escape it. The issue itself rates it only as a supplement. |
| 3. Context hint | At `SessionStart`, add "prefer Edit/Write over shell edits on leased paths; shell edits are only seen afterwards". | No cost. | Advisory only. |
| 4. Daemon file watcher (FSEvents/inotify) | Watch the checkout. Attribute each change to the session with a Bash call in flight (the idle tracker already knows, `src/daemon/hooks.rs:165-168`). | Sees ignored files and processes outside Claude Code. | A new dependency and a long-running watcher per repo. Attribution is a guess when several calls are in flight. |
| 5. Claude Code `FileChanged` hook | The docs say it "runs the hook no matter what changed the file... a script Claude runs with `Bash`". | Built in. | The watch list is literal filenames from the matcher, or absolute paths from `watchPaths`. It has "no decision control", and only `watchPaths` and `systemMessage` are read from its output. It can't enumerate a tree or warn the model, so at most it feeds the inbox. Whether it accepts `http` hooks is not stated. |
| 6. git pre-commit backstop (`docs/design.md:208`) | Check staged paths against leases at commit time. | Catches everything that gets committed. | Late. Needs a git hook installed per checkout. |

### Recommendation

**1 plus 3 now.** Add 2 only for protected paths, later, if 1 proves too late in practice.

- **What counts as changed:** a path whose file state (exists, size, mtime) differs between the two snapshots. The
  git status list only *nominates* the paths to stat, before and after; the status codes are never compared.
  `git add`, `git commit`, `git stash` and `git reset --soft` change status codes without touching a working-tree
  file, so they report nothing. `git stash`, `git checkout -- f` and `git reset --hard` do rewrite files, and they
  report them. That is correct: the file changed under any lease on it.
- **Which roots:** only the worktree that the hook's `cwd` resolves to. Shell edits into a sibling worktree by
  absolute path stay invisible. That is a known limit, and it is listed with the open questions.
- After-the-fact handling of each changed path, using the same resolution as #24, follows the issue's "Done when"
  (the same warning and activity report as an Edit, after the call at the latest):
  - The lease is free: acquire it for this session (as an Edit would at `PreToolUse`), so teammates see it.
  - Held by another session: put the holder warning (`held_text`, `src/daemon/hooks.rs:355-379`) in
    `PostToolUse` `additionalContext`, reworded in the past tense: "you changed X, which is leased by …; tell them
    or revert". **This doesn't touch W1's deny-first key.** There was no attempt to deny, so a later Edit of the
    same path is still denied once.
  - Protected and held by another session: the same warning, marked as a protected path. Nothing can be refused
    any more. Say so plainly, and record the activity.
  - Report activity `kind: "edit"`, `summary: "edited <path> (shell)"`, with the paths. As today, never command text
    (`src/daemon/hooks.rs:522-524`).
- The snapshot is stored per (session, `tool_use_id`) in a new `Sess` field (`state.rs`, claimed by W1). It runs
  git in `spawn_blocking` under the hook deadline (`hub_deadline`, 800 ms, `src/daemon/mod.rs:63`). It is capped at
  N paths (the inbox notice says when it was cut). If it times out, there is no snapshot and no check. A
  `PostToolUse` with no snapshot does nothing. It fails open, like every other hook path.
- Concurrency: paths that another session in the same checkout reported as an Edit during the window are dropped.
  The warning says "changed while your command ran", not "you changed".
- Background Bash (`run_in_background: true`): don't snapshot. It's unknown when its `PostToolUse` fires (open
  question 3).
- Owners: `hooks.rs` (W1, W2) and `state.rs` (W1). Implement after they merge.

### Acceptance (tests first)

New `tests/shell_edits.rs`. A test drives a `PreToolUse(Bash)` body (a new `pre_bash` helper next to
`pre_edit` in `tests/common`) and the existing `post_bash` (`tests/common/mod.rs:317`, extended to carry a
`tool_use_id`), and changes the file itself between the two calls, playing the role of the shell.

1. `sed_on_leased_path_warns_after_the_call`: A holds `docs/a.md`. B's Bash call rewrites it. `PostToolUse` context
   contains A's session and `docs/a.md`, and the hub shows B's activity `edited docs/a.md (shell)`.
2. `shell_edit_on_free_path_takes_a_lease`: after the call, `wormhole_who` lists B's lease on the path.
3. `git_mv_reports_both_paths`: a rename is reported for the old and the new path.
4. `already_dirty_file_changed_again_is_seen`: a file modified before the call and modified again during it is
   reported (detected by mtime and size).
5. `shell_edit_does_not_consume_deny_first`: after test 1, B's `Edit` of `docs/a.md` is still denied once.
6. `no_snapshot_no_report`: a `PostToolUse(Bash)` with no `PreToolUse` reports nothing and doesn't fail.
7. `command_text_never_leaves_the_machine`: the hub's event for test 1 doesn't contain the command string.
8. `background_bash_is_not_snapshotted`.
9. `git_add_and_commit_report_no_edits`: staging and committing an already-edited file between the two calls
   reports no edit, takes no lease and warns no holder. Only today's `git commit` activity is recorded.
10. Latency (benchmark, not a test): add `PreToolUse(Bash)` and `PostToolUse(Bash)` rows **with the snapshot** to
    `scripts/bench.sh`, on this repo and on a repo of about 10,000 tracked files. Gate: p95 under 50 ms each on
    localhost. This is separate from #26's sub-millisecond gate, which measures the hook call with no snapshot. If
    the gate fails, the snapshot runs only when the session's repo has at least one lease held by another session
    (the daemon can learn this from the hub snapshot).

## 3. Issue #26: bypass can't cover Bash or Read

### What the code does

- The installed `PreToolUse` matcher is `^(Edit|Write|MultiEdit|NotebookEdit)$` (`src/install.rs:17`), and a test
  pins it (`src/install.rs:83-86`). Bash and Read never reach `pre_tool_use`.
- The bypass logic already handles them. Full bypass covers Bash, the edit tools and Read; scoped bypass covers
  Bash allowlisted commands and edits, never Read (`src/daemon/deleg.rs:556-558`, `595-634`).
- `join.sh` rebuilds our entries on every run: it drops each existing entry that points at the daemon, then appends
  the new ones (`scripts/join.sh:106-109`). A hand-widened matcher is reset, as the issue suspected.
- Cost of one more hook call: with no contract, `bypass` returns the output unchanged after one map lookup
  (`src/daemon/deleg.rs:649-651`), and `lease_check` returns at once for non-edit tools
  (`src/daemon/hooks.rs:402-405`). What's left is `ensure_session`: `repo::find` (file reads) plus `hello`, which
  is cached per link generation (`src/daemon/mod.rs:193-200`) and fails fast when disconnected
  (`src/daemon/mod.rs:159-161`). The closest measured path is `PostToolUse` with no hub call, at 0.10 ms p50
  (`docs/design.md:218`). That excludes Claude Code's own per-hook overhead, which isn't measured.

What Claude Code does with the answer (permissions page, "Precedence among rules, hooks, and mods"):
"PreToolUse hook decisions don't bypass permission rules. Claude Code evaluates deny and ask rules regardless of
what a PreToolUse hook returns". So a user's own deny or ask rule still wins over a contract's `allow`, which is
the intended safety property. The hooks reference adds that `allow` "skips the permission prompt, except for
actions no mode auto-approves and reads from network paths". In plan mode, a hook's `allow` "has no effect on a
file edit or another call that isn't read-only".

### Options

| Option | Gains | Costs |
|---|---|---|
| A. Always use `^(Edit|Write|MultiEdit|NotebookEdit|Bash|Read)$` | One config for everyone. `join.sh` keeps it by construction. It is also the "before" point that #25 needs. | One more local HTTP round trip per Bash and Read call. |
| B. Widen only when a delegation policy is installed | No extra calls for people who never delegate. | `install` must know whether a policy exists (`join.sh` installs one at `scripts/join.sh:57`). Two configs to test. #25 loses its before point for everyone else. |
| C. `*` (every tool) | Future tools are covered. | MCP tools, Grep and Glob all go through the daemon for nothing. |
| D. `join.sh` merges the matcher instead of replacing it | Keeps hand edits. | Merging regexes is fragile. Unnecessary once A is in place. |

### Recommendation

**A.** Change `src/install.rs:17` and its test at `src/install.rs:83-86` in the same commit. `join.sh` needs no
change: it reinstalls whatever `install` prints.

Side effects to handle in the same change:

- The idle tracker: a `PreToolUse` now marks every Bash and Read call as in flight (`src/daemon/hooks.rs:165-168`).
  Only `PostToolUse` clears it (`src/daemon/hooks.rs:174-177`). A long or failed Bash call, and a denied call that
  never gets a `PostToolUse`, therefore holds the updater back for up to `TOOL_CALL_STALE`, 600 s
  (`src/daemon/updater.rs:16`, `46-50`). This already happens for edit tools today. It's acceptable, but should be
  noted in `docs/design.md`. Also register `PostToolUseFailure` if it accepts HTTP hooks (open question 4).
- Body-level refusals now reach Bash and Read. A body that can't be read, parsed or reduced is denied before the
  tool name is known (`src/daemon/hooks.rs:67-73`, `104-118`), and the reason says "The edit was refused". Keep the
  deny: the daemon can't tell which tool it was. But reword it to "The tool call was refused", and add a test that
  an oversized Bash body gets that reason. A Bash `command` over 4 KiB arrives blanked by the shrinker, so it gets
  no `allow`, even under a contract, and prompts as usual. That is the safe direction, but it should be stated in
  `docs/design.md`.
- `docs/design.md:193-194` should say that Bash and Read pass through `PreToolUse` and get no decision outside a
  contract.

### Acceptance (tests first)

1. `install_matcher_covers_bash_and_read` (unit test in `src/install.rs`): the matcher equals the new string, and
   as a JavaScript-style regex it matches `Bash` and `Read` but not `NotebookRead` or `Grep`. Unanchored regex
   matching is the documented rule: "`Edit.*` matches both `Edit` and `NotebookEdit`".
2. `bash_under_scoped_bypass_is_allowed_through_the_installed_hook` (acceptance test): a body for an allowlisted
   command gets `allow`. Without a contract, the same body gets `{}`.
3. `read_under_full_bypass_is_allowed_scoped_is_not`.
4. `join_rerun_keeps_the_wide_matcher`: a shell test (or a Python check in CI) runs the merge block of `join.sh`
   twice over a settings file and checks the matcher.
5. Benchmark: add a `PreToolUse(Bash)` row (no contract) to `scripts/bench.sh` and record it in `docs/design.md`
   "Measured". Gate: p95 under 1 ms on localhost.

## 4. Unbuilt: rate limits

### What the code does

The hub's `Delegate` handler checks ownership, the target, the repo and the contract
(`src/hub/mod.rs:1125-1194`), with no limit per sender. `Send` checks size and emptiness
(`src/hub/mod.rs:940-950`). The only bound is at the receiver: 100 notices per session (`INBOX_MAX`,
`src/daemon/state.rs:14`) and 8,000 characters per hook (`docs/design.md:238`).

### Options

| Option | Gains | Costs |
|---|---|---|
| A. In-memory token bucket in the hub, per sender `peer.key()` (user@machine), separate buckets for `Delegate` and `Send` | A loop is stopped where it starts. Answers with a `Rejected` error that the sending tool shows. | Resets on hub restart. Needs a number to be chosen. |
| B. Per receiving session at the hub | Protects one target from many senders. | A runaway sender is still free to spam others. |
| C. Receiver-only (today) | Nothing to build. | The hub log and every daemon still carry the spam. |

### Recommendation

**A**, with a cap on pending requests per sender: a sender can have at most K `Delegate` requests still `pending`.
Suggested defaults, for the owner to confirm: `Delegate` 10 per minute per sender and K = 5; `Send` 60 per minute
per sender. Both are configurable on `wormhole hub` the way `log_max_entries` is (`src/hub/mod.rs:39-42`).
The error text names the limit and when to retry. Owner: `src/hub/mod.rs` is W2's (other regions); implement
after W2 merges.

Tests: `delegate_rate_limited_per_sender`, `pending_cap_per_sender`, `send_rate_limited_per_sender`,
`limits_are_per_sender_not_global` (a second user is unaffected), all in a new `tests/rate_limits.rs`.

## 5. Unbuilt: a result when a contract closes on time or steps

### What the code does

- `kill` closes contracts and posts `DelegateResult { status: "revoked" }` to the hub
  (`src/daemon/deleg.rs:418-451`).
- `expire` (time ran out, `src/daemon/deleg.rs:395-414`) and the step budget running out
  (`src/daemon/deleg.rs:747-758`) only call `closed`. That audits the close and notifies the receiving session
  (`src/daemon/deleg.rs:370-392`). The sender is never told, and the hub row stays `accepted`.
- The hub accepts only `done`, `failed`, `partial` and `revoked`, and only while the row is `accepted` or
  `informed` (`src/hub/store.rs:828-833`). A finish releases the recipient's leases covered by the contract paths
  (`src/hub/store.rs:849-856`). The hub has no expiry for accepted rows; it expires only `pending` ones
  (`src/hub/store.rs:693-699`).

### Options

| Option | Gains | Costs |
|---|---|---|
| A. The daemon posts `failed` with a summary "contract closed: its time ran out" (or "its step budget is spent") | No protocol change. Works with today's hubs. Leases are released at once rather than at TTL. | `failed` conflates "ran out" with "the work failed". |
| B. A new status `expired` | Honest. | A hub change at `src/hub/store.rs:831`. An old hub rejects it (best effort: the result is lost, as today). |
| C. The hub expires `accepted` rows past the contract TTL | Works even if the receiving daemon is dead. | The hub must store the TTL. More schema. |

### Recommendation

**A now, C later.** Post `failed` with the reason as the summary, from `check`/`sweep` (async), not from the
sync `expire`: `expire` returns the closed list and the caller sends. Use the existing `d.hub_delegates()` guard
(`src/daemon/deleg.rs:447`). The first result wins: if the daemon's timeout result lands first, the session's own
later `wormhole_result` is rejected with "no open request" (`src/hub/store.rs:828-829`). The tool error should then
read "the contract already closed: <reason>". `deleg.rs` is unclaimed.

The step-budget close runs inside the `PreToolUse` answer path (`src/daemon/deleg.rs:747-758`), not in the sweep.
Its result must not delay the hook answer. Queue it (fire-and-forget through `send_up`, the way read receipts are
sent at `src/daemon/hooks.rs:286-294`), or push it onto a pending list that the next `sweep` tick (250 ms,
`src/daemon/deleg.rs:472-477`) sends. The second option keeps one sending path for both closes and is preferred.

Tests (`tests/delegation_close_result.rs`): `ttl_close_posts_failed_result_to_sender`,
`step_budget_close_posts_failed_result`, `late_result_after_timeout_is_rejected_with_reason`,
`timeout_result_releases_contract_leases`.

## 6. Unbuilt: event-log retention

### What the code does

- `events` (`src/hub/store.rs:45-53`) is append-only and never pruned. It holds message bodies
  (`docs/design.md:239`). The team log, by contrast, has a row cap and a maximum age (`src/hub/store.rs:862-883`,
  `src/hub/mod.rs:39-42`, `696-705`).
- Daemons resume from a per-peer cursor (`src/hub/store.rs:67`, `src/hub/mod.rs:409`, `456`). The hub replays
  `events_after(cursor)` (`src/hub/mod.rs:738-746`). Undelivered messages survive a daemon restart because of this
  replay (`docs/design.md:208`). The daemon holds its cursor back for undelivered messages for up to 24 h
  (`HOLD_CURSOR_MS`, `src/daemon/state.rs:17`).
- A daemon whose cursor is ahead of the hub's head lowers its cursor to the head (`src/daemon/mod.rs:400-405`).
  Nothing handles a cursor that is *behind* the oldest kept event.
- The head is `MAX(seq)` of the rows that remain (`src/hub/store.rs:337-343`). If pruning ever emptied the table,
  the head would read 0, and every daemon would take that for a hub reset. `AUTOINCREMENT` keeps new seqs above
  the old ones, so nothing would be replayed twice, but the reset path would run for no reason.
- `cursors` holds only `key, seq` (`src/hub/store.rs:67`), with no time a peer was last seen.

### Options

| Option | Gains | Costs |
|---|---|---|
| A. Age only (delete `ts < now - max_age`) | Simple, mirrors the team log. | A daemon offline longer than max_age silently loses messages. |
| B. Age, with a floor at the lowest cursor of recently seen peers | Never drops what an active daemon still needs. | One stale peer pins the log forever, unless "recently seen" has its own cutoff. |
| C. Row count cap | Bounded size. | Drops by volume, not by age. A burst can push out live messages. |

### Recommendation

**B with a hard cap.** Delete events where `ts < now - max_age` **and** `seq < min(cursor of peers seen within
max_age)`. A peer that hasn't been seen within max_age no longer holds the floor. Run it in the hub sweep
(`src/hub/mod.rs:696`). Default max_age is 30 days, configurable, and 0 keeps everything (the team log's
convention). The welcome carries the oldest kept seq. A daemon whose cursor is below it puts one notice in each
session's inbox: "events before <time> were pruned; some messages may be missing". It must never drop events
silently. `leases`, `delegations` and `session_owners` aren't events and aren't pruned. Owners: `src/hub/mod.rs`
and `src/daemon/mod.rs` (W1, W2); `store.rs` is unclaimed.

Schema change: add `seen INTEGER NOT NULL DEFAULT 0` (in ms) to `cursors`, updated whenever `set_cursor` runs
(`src/hub/mod.rs:456`). Because `CREATE TABLE IF NOT EXISTS` doesn't add columns to an existing table, this needs an
`ALTER TABLE` migration on open. Rows with `seen = 0` (from before the upgrade) hold the floor for one max_age after
the upgrade, then lapse. The prune always keeps the newest event, so the head never falls back to 0.

Tests (`tests/retention.rs`): `old_events_pruned_after_max_age`, `active_cursor_holds_the_floor`,
`stale_peer_does_not_hold_the_floor`, `daemon_behind_floor_gets_gap_notice`, `zero_max_age_keeps_everything`,
`prune_keeps_the_newest_event_so_head_never_resets`, `cursor_seen_column_migrates_an_old_database`.

## Suggested order

1. #26 matcher (small, independent of the claims, and the before point that #25 needs).
2. Contract-close result (`deleg.rs`, unclaimed).
3. #24 `tool_path` (after W1/W2 merge `hooks.rs`).
4. #25 snapshot (after 1 and 3, and after W1's `Sess` changes).
5. Rate limits and retention (after W2's hub changes).

Each step follows the build loop: the tests above are written first and protected, then implementation, then the
full suite.

## Open questions

1. **Bypass in other worktrees (owner).** Should a contract's `allow` follow #24's wider resolver, so delegated work
   in a sibling worktree goes without prompts, or stay on the session root (the recommendation)?
2. **Does `cwd` follow a Bash `cd`?** The hooks docs say `CwdChanged` fires "when Claude executes a `cd`
   command". They don't say that later hooks' `cwd` changes. If it does, #24 also self-heals for sessions that `cd`.
3. **Background Bash.** When does `PostToolUse` fire for `run_in_background: true`: at launch or at exit? This
   decides whether #25 can cover it.
4. **`PostToolUseFailure`.** Does it accept `http` hooks, and does it carry `tool_use_id`? A failed `sed` may still
   have written files, and only this event would clear the in-flight entry and take the after-snapshot.
5. **Subagents.** The hooks reference says: "When a subagent calls a tool, tool events such as `PreToolUse` and
   `PostToolUse` fire the same configured hooks as in the main conversation, and the input carries the `agent_id`
   and `agent_type` common input fields". It doesn't say whether `session_id` is the parent's. If it is, and a
   subagent works in another worktree, then one session flips between repos on each hook
   (`src/daemon/hooks.rs:243-248`). Per-session `repo` state is then the wrong place for #24's lookup. #24 avoids
   the issue by resolving from the file, not from the session's `repo`. #25's snapshot would need to be keyed on
   `(session, agent_id, tool_use_id)`. Leases are shared between parent and subagent either way.
6. **`settings.local.json` in linked worktrees.** Does "the git repository root" mean the worktree's own root? If
   so, a session started in a worktree that `join.sh` never touched has no wormhole hooks (#24, option D).
7. **Deny in `acceptEdits`, auto and `bypassPermissions` modes (mostly answered).** The hooks guide
   (<https://code.claude.com/docs/en/hooks-guide>, "Hooks and permission modes") says: "a hook that returns
   `permissionDecision: "deny"` blocks the tool even in `bypassPermissions` mode or with
   `--dangerously-skip-permissions`. `PreToolUse` hooks fire before any permission-mode check, in every permission
   mode, including `dontAsk`." The remaining caveat is from the permissions page: without managed settings or a
   Team/Enterprise login, an installed mod that handles `tool.check` "can approve a call that a `PreToolUse` hook
   blocked". This was passed to W1 for #1. A one-off real-session check is still worthwhile.
8. **Ignored protected files, and shell edits in other worktrees.** A `sed -i` into a sibling worktree by absolute path is outside the snapshot root, so #25 misses it too.
   **Ignored protected files.** `git status` doesn't list ignored files, so a `sed -i .env` is
   missed by #25. Is option 4 (a watcher) worth it for protected globs only?
9. **Rate-limit and retention defaults (owner).** 10 Delegate per minute, 5 pending, 60 Send per minute, 30 days.
10. **`failed` versus a new `expired` status (owner)** for a contract that closes on time or steps.
