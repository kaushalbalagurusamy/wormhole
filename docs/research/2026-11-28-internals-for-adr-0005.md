# wormhole internals, for ADR 0005

Source: `~/wormhole-src` at commit 7c5707c (merge of ADR 0004). Read on 2026-11-27. Read-only; nothing was run.
Paths are relative to `~/wormhole-src` unless they say otherwise. **[code]** means the code says so directly.
**[inferred]** means runtime behaviour I traced through the code but did not run. No test covers the
dead-session cases (`tests/` has no test that sends to an ended session).

## 0. The three 2026-11-27 failures in one paragraph each

- **deploy-notifier (failure 1).** a team project's deploy script pipes a fake `SessionStart` into
  `wormhole hook` (line 10), then runs `mcp-channel` with `CLAUDE_CODE_SESSION_ID=deploy-notifier`, sends `to:"all"`
  and closes after 3 s (lines 12-16). Nothing in wormhole can tell this apart from Claude Code (section 6). The
  daemon keeps a `Sess` for `deploy-notifier` in memory for good, because only `SessionEnd` removes one
  (`src/daemon/hooks.rs:228`). A message to `session:deploy-notifier` is accepted and queued in that inbox. The
  next the deploy script run's fake `SessionStart` then **drains the inbox** (`hooks.rs:202` `take_inbox`) and
  sends read receipts (`hooks.rs:286-294`). Its output goes to `/dev/null` (the script discards its output). So the message is
  marked read and thrown away, with no bounce. **[code + inferred]**
- **Idle polling (failure 2).** Without the channel flag, notices wait in the daemon's in-memory inbox until
  the next `UserPromptSubmit` or `PostToolUse` hook (`hooks.rs:210-218`). Channel push is attempted anyway
  (`state.rs:77-79`). Claude Code drops it silently when channels are off (`docs/design.md:196`). Nothing can
  wake an idle session; `asyncRewake` is listed as "to be verified" (`design.md:69`). **[code]**
- **Truncation (failure 3).** The hub accepts up to 4096 bytes (`src/proto.rs:7`, `src/hub/mod.rs:947`). Every
  delivered notice, pushed or pulled, is cut to **2000 escaped characters**, including the daemon's own header
  line (`src/text.rs:12`, `text.rs:137`, `src/daemon/state.rs:196-200`). `wormhole_log` cuts the stored text
  to **1500 characters** (`src/daemon/log.rs:13,109-116`). No tool returns the full stored text (section 4).
  **[code]**
- **Orchestrator session churn.** A `session:<id>` send resolves through a permanent binding table, not
  through presence. A reply to a dead id is therefore accepted (`"sent (seq N)"`) and lands in an inbox
  nobody drains (section 2). **[code]**

## 1. Session lifecycle

**Identity fields.** The hub keeps `SessionInfo {session, user, machine, repo, branch, task, since, last_seen}`
(`proto.rs:234-244`). `user` and `machine` come from the connection's Tailscale identity, never from the
payload (`proto.rs:209-210`, `hub/mod.rs:868-879`). `session`, `repo`, `branch` and `task` are self-reported
in `Hello` (`proto.rs:68-73`). `repo` is the normalised `origin` URL or `git config wormhole.repoId`
(`design.md:200`). Nothing records a client type or kind (section 6).

**Creation.** No explicit "create" exists. **Any** hook event with a `session_id` creates the daemon-side
`Sess` and says hello: `handle_event` → `ensure_session` (`hooks.rs:187-194, 236-253`). `State::sess()` is
get-or-insert (`state.rs:162-166`). `SessionStart` reaches the daemon through the `wormhole hook` command,
because Claude Code allows no HTTP `SessionStart` hook (`src/hookcmd.rs`, `src/install.rs:15`). The other
events arrive as HTTP hooks with a bearer token (`install.rs:16-19`). On the hub, `Hello`
(`hub/mod.rs:831-895`):
- validates the id (`field`, `hub/mod.rs:525-530`: 1-512 bytes, no control characters);
- **binds the id to its first `user@machine` permanently** in SQLite `session_owners`
  (`hub/store.rs:378-397`; the comment at :377 reads `shortcut: bindings are never pruned`). Another machine
  reusing the id is refused (`hub/mod.rs:842-848`). ADR 0004's one-time move from the placeholder name is at
  `store.rs:388-393`;
- inserts the session into the in-memory presence map `Hub.sessions` and emits `hello` when something changed
  (`hub/mod.rs:849-893`).

A daemon re-hellos every session it knows after each reconnect (`src/daemon/mod.rs:416-425`). If the hub
answers "unknown session", `Daemon::request` re-hellos and retries once (`daemon/mod.rs:146-156`).

**`mcp-channel`** reads its session from the `CLAUDE_CODE_SESSION_ID` environment variable (`src/mcp.rs:275-277`).
It `attach`es to the daemon socket for push (`mcp.rs:249-271`, `daemon/sock.rs:199-205`). Its tool calls go
to socket op `tool`, which refuses only if no hook has run for that id on this machine (`sock.rs:213-217`).
After `/clear` the MCP server keeps the old id (`design.md:198`).

**Expiry.**
- Hub: a session with no hello or heartbeat for **120 s** (`PRESENCE_TIMEOUT_MS`, `hub/mod.rs:51`) is removed
  by the 500 ms sweep. The sweep releases its leases and emits `bye {reason: timeout}` (`hub/mod.rs:710-733,
  1423-1429`). `Bye` (from the `SessionEnd` hook, `hooks.rs:219-229`) does the same immediately
  (`hub/mod.rs:903-912`). The **id binding is never removed** (test `session_id_cannot_be_taken_over`,
  `hub/mod.rs:1459-1491`).
- Daemon: the heartbeat task runs every 30 s. It heartbeats a session that was active in the last **30 min**,
  *or that has any channel subscriber attached* (`daemon/mod.rs:484-507`). `last_active` is set only by a
  hook (`hooks.rs:241`) or when a `Sess` is first created (`state.rs:67`). The daemon drops a `Sess` only on
  `SessionEnd` (`hooks.rs:228`) or at a daemon restart, since state is in memory.
- Consequence **[inferred]**: an idle session without a channel leaves `who` about 32 min after its last
  tool call. A session with `mcp-channel` attached stays in `who` for as long as that process lives, even
  with no human or model behind it. A crashed session (no `SessionEnd`) keeps its daemon `Sess` and inbox
  until the daemon restarts.

**"Last seen"** is `SessionInfo.last_seen`: the hub's clock at the last `Hello` or `Heartbeat`
(`hub/mod.rs:856, 877, 896-901`). Heartbeats come every 30 s whether or not the session is doing anything.
So it means "the daemon thinks this session is recent or has a channel attached", not "the model read
anything".

**What `who` lists** (`hooks.rs:586-726`, from `Request::Snapshot`, `hub/mod.rs:1377-1412`):
- leases in this repo;
- the other sessions in the hub's presence map in this repo, with branch, task and last seen. Sessions in
  other repos are only counted;
- this session's delegations (the newest 50 for this machine, `hub/mod.rs:54, 1379`);
- daemon commit and update status.

Lines that don't fit about 1700 characters are counted as "and N more" (`hooks.rs:601`).

## 2. Addressing and routing

The tool parses `to` (`sock.rs:305-313`): `all` or `broadcast` → `Target::Broadcast`; `session:<id>` →
`Target::Session`; `user:<name>` → `Target::User`. Anything else is an error. `<name>` is the **Tailscale
login** (`peer.user`), for example `alice@github`, not a display name.

**Hub `Send`** (`hub/mod.rs:940-975`):
```rust
Target::Session(s) => {
    let (u, m) = db(self.store.lock().unwrap().session_owner(s))?
        .ok_or("no such session")?;
```
- `session:<id>` is resolved through **`session_owners`, the permanent binding table**, not presence. The
  outcomes:
  - **Never existed** (never hello'd anywhere): error `no such session`. This is the only bounce.
  - **Ended, timed out or a dead orchestrator id**: accepted. The hub returns `{"seq": N}` and the tool says
    `sent (seq N)`. The message is stamped with the bound `to_user` and `to_machine`.
- `user:<name>`: checked only for syntax (`field`). A misspelt or absent user is accepted and reaches nobody.
- `all`: always accepted.

**Fan-out.**
- Hub, `Hub::visible` (`hub/mod.rs:766-789`): a session message goes to the one machine bound to the id, a
  user message to every connection of that user, a broadcast to every connection on the hub. Fan-out is not
  limited to the repo (`all` crosses repositories at this stage).
- Daemon, `State::apply` `"msg"` (`state.rs:182-221`):
  - A session target is queued into `self.sess(id)`, which **creates** a `Sess` if the daemon doesn't know
    the id.
  - A user or broadcast target is queued into **every** session the daemon holds in memory: stale ones,
    sessions in other repos and fake ones such as deploy-notifier. It is not filtered by repo.
  - The sender's own session is skipped (`state.rs:208`).

**Dead, never-existing or never-reading targets.**
- **No bounce, ack or error reaches the sender** in any of these cases **[code]**. The only signals are:
  - the synchronous hub error for a never-bound id;
  - a malformed `to`;
  - a body that is too large or empty (`hub/mod.rs:947-952`).
- **Read receipts exist but never reach the sender as a notice.** `take_inbox` sends `MsgRead`
  (`hooks.rs:286-294`), and the hub emits `msg.read {seq}` (`hub/mod.rs:976-980`). `msg.read` is not a `msg`,
  so `visible` sends it to every machine. The daemon uses it only to drop the message from the reader's own
  inbox (`state.rs:320-326`). It is not in the team log (`log_event` is never called for it). The activity
  page lists it as a raw `msg.read` row with the reader's session (`hub/page.rs:211-222`; the generic row omits which seq was read), but no
  tool exposes it. A "was it read?" signal therefore exists in the event log, unused.
- **Phantom re-registration [inferred, not tested].** Suppose a message arrives for an id this daemon has no
  `Sess` for, for example after a daemon restart or for an orchestrator id. Then:
  1. `sess()` creates one with `last_active = now` (`state.rs:67, 212`);
  2. the heartbeat loop picks it up (`daemon/mod.rs:494`);
  3. the hub answers `unknown session; send hello first` (`hub/mod.rs:812-818`);
  4. `request()` re-hellos it (`daemon/mod.rs:149-155`) with an empty repo, since the `Sess` has no `cwd`.

  The dead session is back in the hub's presence map for about 30 min. It shows in `who` only as "N other
  sessions … in other repositories", because its repo is empty (`hooks.rs:617, 666-671`).
- **Cursor pinning [code].** An undelivered message holds back the machine's hub cursor for up to **24 h**
  (`HOLD_CURSOR_MS`, `state.rs:15-17, 149-160`). After that the daemon stops holding it, but the message
  stays in the in-memory inbox (at most 100 per session, oldest dropped, `state.rs:14, 80-83`).
- **Delegation is stricter.**
  - `Delegate` requires the target to be in the **live presence map** (`hub/mod.rs:1138-1144`) and its daemon
    to advertise `delegation` (`hub/mod.rs:1145-1147`). Otherwise it errors synchronously.
  - `LeaseGrant` and `LeaseDeny` also use presence (`hub/mod.rs:1073, 1110`).
  - If the target daemon no longer knows the session, `on_request` silently returns
    (`daemon/deleg.rs:120-122`). The hub marks the row `expired` after 10 min (`store.rs:157-158, 693-699`),
    but `sweep_once` emits **no event** for that (`hub/mod.rs:698`). The sender learns of it only from
    `who`'s delegation list.

## 3. Delivery

Path into a session (`state.rs:77-85`): `Sess::notify` first sends the notice to every attached channel
subscriber, then appends it to the inbox. The two paths:
- **Push:** the daemon socket → `mcp-channel` → `notifications/claude/channel` (`mcp.rs:182-198, 249-271`).
  This needs Claude Code started with `--dangerously-load-development-channels server:wormhole`
  (`README.md:50-52`, `install.rs:33`). Push **does not** mark a message read, because Claude Code drops
  events silently when channels are off (`design.md:196`).
- **Pull:** `take_inbox` (`hooks.rs:256-303`) runs on:
  - `SessionStart` (`hooks.rs:202`);
  - `UserPromptSubmit` (`:217`);
  - `PostToolUse` (`:213`; matcher `*`, `install.rs:18`).

  It returns notices as `additionalContext`, up to 8000 characters per hook (`text.rs:9, 143-169`). Notices
  that don't fit stay for the next hook. Delivered messages get `MsgRead` and advance the cursor
  (`hooks.rs:284-301`). `PreToolUse` doesn't drain the inbox.

**Durable state.**

| State | Where | Survives a hub restart | Survives a daemon restart |
|---|---|---|---|
| Event log (every `msg`, lease, `hello` and so on), not pruned | hub SQLite `events` (`store.rs:45-53`) | yes | n/a |
| Per-**machine** cursor (`user@machine`, not per session) | hub `cursors` (`store.rs:67, 358-375`); set from daemon `Ack` (`hub/mod.rs:455-457`) | yes | yes |
| Session id → owner binding | hub `session_owners` | yes | yes |
| Leases, delegations, team log | hub SQLite | yes | yes |
| Presence (`Hub.sessions`) | hub memory (`hub/mod.rs:66`) | no; rebuilt by re-hello (`daemon/mod.rs:416-425`) | n/a |
| Inboxes, lease tokens, files read, `Sess` list, open contracts | daemon memory (`state.rs:44-58`, `daemon/mod.rs:129-130`) | yes (daemon keeps running) | **no** |

Replay after a daemon restart: `Resume {from: None}` makes the hub use the stored cursor (`daemon/mod.rs:371`,
`hub/mod.rs:496-503`). The cursor sits before the oldest undelivered message (`state.rs:146-160`). Replay
reaches back at most 100,000 events (`hub/mod.rs:494`).
- **[inferred]** Replayed **session-targeted** messages are queued again, into a freshly created `Sess`. That
  is the phantom case above.
- **[inferred]** Replayed **user and broadcast** messages are queued only into the sessions the daemon
  already knows. Right after a restart that set is empty, so they are dropped (`state.rs:186-187`). This
  matches `design.md:43` ("reaches the sessions known on each machine when it arrives").
- Replayed `msg.read` events remove messages that were already read (`state.rs:320-326`).

So the only durable inbox is "the hub event log plus a per-machine cursor". **No per-session or
per-recipient durable cursor or inbox exists.**

**Duplicates.** A notice can arrive by push and again by pull, because push never removes it from the inbox.
A replay can also repeat it. The daemon drops events it has already seen by `seq` (`state.rs:169-173`). The
model is told "same seq means same message" (`mcp.rs:18`). Every notice's meta carries `seq`
(`state.rs:104-110`).

## 4. Truncation

| Where | Limit | Code | Effect |
|---|---|---|---|
| Send, hub | 4096 **bytes**, else an error (not a cut) | `proto.rs:7`, `hub/mod.rs:947-949` | the sender sees the error |
| **Every delivered notice** (push and pull) | **2000 characters after escaping** (`<` costs 4, `&` costs 5), then `…[truncated]` | `text.rs:12-14, 64-95, 137`; built in `state.rs:136` | **this is the cut receivers saw** |
| What the 2000 includes | the daemon header `Message from session <id> (<user>@<machine>) to <x>:\n` plus the body | `state.rs:196-200` | about 1850 characters of body for a typical long id |
| Hook `additionalContext` | 8000 characters per hook (Claude Code's cap is 10,000) | `text.rs:8-9, 143-169` | the rest waits for the next hook; only a single block over 8000 is cut (`:153-160`), which a message can't reach |
| `wormhole_log` text | 1500 characters per part (text, spec, exit, fields), then `…[truncated]` | `log.rs:13, 109-127` | **shorter than push**: the log can't recover a cut message |
| `wormhole_log` answer | 40,000 characters (`log.rs:15`); hub reply 256 KiB (`store.rs:89, 957-979`); 50 rows by default, at most 200 (`hub/mod.rs:1329-1332`) | | older or newer entries are dropped and flagged `more` |
| Delegation request notice | header budget 950 (330 more with `ref`), task text at most 1000 and whatever fits in 2000 | `deleg.rs:35-39, 344-360` | the limits are written first so they can't be cut |
| Delegation ack and result notice | summary 600, fields 500 | `state.rs:298-299` | |
| Task, summary, lease reason | 200 characters | `proto.rs:9, 15` | |
| MCP tool error text | 500 characters, one line | `mcp.rs:242` | |

Why, as the code comments say:
- 8000 characters keep each hook under Claude Code's 10,000-character `additionalContext` cap (`text.rs:8`).
- 2000 per block ("most characters of one relayed body", `text.rs:11`) lets several notices share one hook,
  and keeps one message from crowding out the others.
- The design treats receiver-side caps as guards against loops (`design.md:82, 238`).

The hub stores the **full** text in the team log (`hub/mod.rs:973`), but no tool returns it uncut **[code]**.

## 5. Delegation (ADR 0001) and the team log (ADR 0002)

**What exists.**
- `wormhole_delegate` (`mcp.rs:113-131`, `sock.rs:438-481`) sends a `Contract` (`proto.rs:336-365`):
  - `task_id`, `kind`, `spec`, `paths`, `commands`, `exit`, `ttl_secs`, `max_steps`, `result_fields`, `ref`
    and `text`;
  - **exactly one target session**, which must be live, in the same repo, with a daemon that has a policy
    (`hub/mod.rs:1125-1195`).
- The hub stores a `delegations` row (`store.rs:69-76, 629-654`). The request id is the event `seq`.
- States: `pending`, `accepted`, `informed`, `declined`, `expired`, `done`, `failed`, `partial` and `revoked`
  (ADR 0001 decision 3; `store.rs:741-800, 831`).
- Only the **target daemon** decides, from its local policy (`deleg.rs:113-235`). `DelegateAck` is
  idempotent (`fresh: false` on a repeat, `store.rs:730-732`). On acceptance it atomically hands off the
  leases on the contract paths (`store.rs:741-795`).
- `wormhole_result` (`hub/mod.rs:1263-1311`, `store.rs:814-859`) is allowed only from the target, only on an
  `accepted` or `informed` row. It validates the schema (`review` needs a verdict and findings with
  `path:line`; `task` needs artifacts, `store.rs:106-155`). It releases the leases and notifies the sender
  (`state.rs:283-308`).
- Pending requests expire after 10 min, silently (section 2). Contracts live in daemon memory, and a restart
  closes them (`deleg.rs:4`, ADR 0001 decision 7).

**Team log.**
- The hub writes rows of kind **`msg`**, **`request`** (`Delegate` only, `hub/mod.rs:1185-1193`), **`ack`**
  (fresh acks only, `:1249-1257`) and **`result`** (`:1301-1309`) to `team_log` (`store.rs:77-85`). Plain
  sends are written as `msg` (`hub/mod.rs:973`).
- A row is written only if the authoring daemon advertised `team-log` and the session has a non-empty repo
  (`hub/mod.rs:651-673`).
- Queries filter by since, session, user, kind and task id (`store.rs:889-981`).
- Retention: 10,000 rows and 30 days, shared across all repos (`hub/mod.rs:47-48`).

**Why `wormhole_log kind=request` was empty on 2026-11-27 [code].** `kind=request` matches only `Delegate`
rows. Requests sent with `wormhole_send` are `kind=msg`, and nothing distinguishes a request from chatter.
Not determined: whether any `wormhole_delegate` call was made that day.

**How much of "requests as first-class claimable tasks" this already covers.**
- **Covered:**
  - a durable task record with an id and states;
  - addressed delivery with a notice to the receiver;
  - an idempotent accept;
  - lease hand-off on acceptance;
  - a typed result with schemas, sent back to the sender;
  - log visibility by `task_id`;
  - `ref` links.
- **Missing:**
  - **Claiming.** A request names exactly one live session (ADR 0001 decision 2, ADR 0002 decision 4). A
    "user" or "anyone in the repo" task that the first taker claims doesn't exist; ack is "the named target
    accepts".
  - Addressing a **user or role** instead of a session id. Ids churn, so this is what failure 4 needs.
  - Tasks **without a delegation policy**. The target daemon must have `--delegation-policy`, or the hub
    refuses with "does not accept delegated tasks". A no-permission "please do X" task therefore isn't
    possible on machines without a policy.
  - **Notifying the sender on expiry**, and reassigning an expired or orphaned task.
  - Surviving a receiver restart: the contract closes and a replayed request is never reopened
    (`deleg.rs:161-167`).
  - A list of open tasks across the repo (`who` shows only this machine's newest 50).

## 6. Capabilities and authentication

- **Hub, per WebSocket connection:**
  - refuses any `Origin` header (`hub/mod.rs:352-354`);
  - checks Host against the listen address, `--hostname` names or the TLS certificate names, against DNS
    rebinding (`hub/mod.rs:315-344, 506-519`);
  - identity is `tailscale whois --json <peer ip>` on every connection (`identity.rs:120-158`). With static
    identity a header claim is allowed, on a loopback hub only (`identity.rs:123-128`, `hub/mod.rs:231-233`);
  - the optional `--allow` list of logins or `tag:x` (`identity.rs:115-118`). A tagged node's user is its
    first tag (`identity.rs:208-211`);
  - the first frame must be `Resume` (`hub/mod.rs:384-397`). Its capability list
    (`delegation`/`team-log`/`update`) is **self-declared** and counted per `user@machine`
    (`hub/mod.rs:113-161, 398`).
- **Hub, per request:** `own(peer, session)` requires that the session is in presence and bound to this
  `user@machine` (`hub/mod.rs:812-818`). Session ids are not secret; ownership is per machine.
- **Daemon:**
  - Unix socket in a 0700 directory, socket 0600, peer uid must equal the daemon's (`sock.rs:25-157`);
  - HTTP hooks on loopback only, with a Host check, no `Origin`, and a constant-time bearer hook token read
    from `hook-token` (0600) (`hooks.rs:30-61, 81-86`; `sock.rs:88-139`).
  - Documented gap: any same-user process (the agent's own shell included) can read the token and use the
    socket, "and so act as any session on that machine" (`design.md:241`).
- **Nothing distinguishes an interactive Claude Code session from a script [code]:**
  - `Hello` has no client-kind field (`proto.rs:68-73`);
  - a session is created by any hook body that carries a `session_id` (`hooks.rs:187-194`);
  - `mcp-channel` takes its id from the environment (`mcp.rs:275`);
  - socket `tool` asks only that some hook has run for the id (`sock.rs:215`).

  The deploy script does exactly this. A script becomes a full peer: `who` lists it, it receives
  `user:`/`all`/`session:` messages, and it can take leases. What gets recorded is whatever the session sent
  (any string, including `deploy-notifier`).

## 7. Leases

- **Binding.** A lease row is `(repo, scope)` → `session, user, machine, token, since, expires`
  (`store.rs:54-64`, `proto.rs:222-232`). Conflict is decided by **session id alone**:
  ```rust
  .find(|l| l.session != who.session && crate::glob::overlaps(&l.scope, scope))
  ```
  (`store.rs:483-488`). Another session of the same user on the same machine is "another session".
- **TTL.** The edit hook leases for 600 s by default and renews on each edit (`daemon/mod.rs:62`,
  `hooks.rs:448-503`). The tool can set its own TTL, clamped to 100 ms-4 h (`store.rs:188-201`). Fencing
  tokens increase on every grant, and a stale token's renew or release is refused (`design.md:60`).
- **Release.** Leases go on `Bye` (`hub/mod.rs:903-912`), on a 120 s presence timeout (`:721-731`), on TTL
  expiry (`:706-709`), on transfer or grant, and when a delegation is accepted or finished.
- **When a session's id changes** (a `/clear` that issues a new id, or a new orchestrator `claude -p` per
  message):
  - Nothing moves leases from the old id to the new one; no rebinding or "same human" link exists **[code]**.
  - The new id's edits to the same files get the conflict warning against the old id (or a deny on a
    protected path) **[inferred]**. The old id's leases last until their TTL, or until the old id's
    presence times out.
  - **[inferred]** If the MCP server keeps running under the old id (`design.md:198`), its attached
    subscriber keeps the old id heartbeating (`daemon/mod.rs:494`). The old id never times out, so its leases
    last until their TTL; explicit leases can be up to 4 h.
  - The remedy is `wormhole_request_transfer`, which the old session can't answer, or waiting out the TTL.
  - Not in this repo, so not determined: whether Claude Code actually issues a new `session_id` on `/clear`
    or resume.
- **Daemon restart.** The daemon forgets its tokens, but the hub keeps the leases. The next edit acquires
  again, and because the session id matches, the hub treats it as its own lease and renews it
  (`store.rs:489-495`, `design.md:208`).

## 8. MCP protocol revision pinning

`mcp.rs:20-32`:
```rust
const PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
```
- The server answers the requested revision if it supports it, and otherwise 2025-06-18. **2026-07-28 is
  left out on purpose.** Claude Code's v2 MCP runtime asks stdio servers for 2026-07-28 by default, and does
  not register a channel server that negotiates it (`design.md:197`, citing the MCP docs section "Push
  messages with channels", read 2026-11-14).
- A test pins this: `never_negotiates_the_revision_that_disables_channels` (`mcp.rs:342-357`).
- The server declares `experimental.claude/channel` and `tools`. It never declares
  `claude/channel/permission` (`mcp.rs:162-164`, test at `:320-340`).
- Not checked here: whether current Claude Code still behaves this way. Look it up before ADR 0005 relies on
  it.

## Open items I could not determine from this repo

- Whether Claude Code changes `session_id` on `/clear` or resume, or keeps it.
- Whether any `wormhole_delegate` was used on 2026-11-27, and the hub's actual `team_log` contents. That
  needs the hub's database.
- The phantom re-registration and the dropped user/all replay are traced in code but not run or tested.
