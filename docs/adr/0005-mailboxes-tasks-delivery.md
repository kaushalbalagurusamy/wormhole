# ADR 0005: Durable mailboxes, claimable tasks and an acknowledged delivery contract

Status: **Decided overnight in part (pending owner review)**, 2026-11-28. Decisions 1 and 4–7 are decided; decisions 2 and 3 are **proposed** until the slice-2 experiments below are run. It amends ADR 0001 (delegation targets) and ADR
0002 (push routing). The research it rests on is in `docs/research/2026-11-28-internals-for-adr-0005.md` (code, at
commit 7c5707c) and `docs/research/2026-11-28-agent-protocols-for-adr-0005.md` (A2A, MCP, Claude Code channels,
Redis Streams, fetched 2026-11-27). This is a one-way door for the wire protocol: daemons auto-update (ADR 0003),
but the new address and task model becomes the contract every client relies on.

## Context

Four failures happened in one team on 2026-11-27. Each traces to the design, not to a bug in one function.

1. **A script became a peer and swallowed a request.**
   - A deploy notifier sends a fake `SessionStart` hook and opens `mcp-channel` to post notices. That makes it a
     full session, because `Hello` carries no client kind (`src/proto.rs:68-73`) and any hook body with a
     `session_id` creates a session (`src/daemon/hooks.rs:187-194`).
   - A teammate's agent addressed a request to that session. The notifier's next fake `SessionStart` drained its
     inbox (`hooks.rs:202`), sent read receipts (`hooks.rs:286-294`) and threw the text away.
   - The sender got "sent (seq N)" and nothing after. Read receipts exist (`MsgRead`) but never reach the sender
     (`state.rs:320-326`).
2. **Idle agents could not be reached, so they polled.**
   - Without Claude Code's development-channels flag, a message waits in daemon memory until the session's next
     tool call or prompt.
   - Channels are a research preview, are not acknowledged, "drop events silently" when unregistered, are ignored
     under `claude -p`, are not documented for `--bg` sessions, and stop working if the server negotiates MCP
     2026-07-28 (`src/mcp.rs:20-23`; Claude Code MCP docs, fetched 2026-11-27).
   - The teammate's orchestrator fell back to checking every 30 minutes.
3. **Session ids are the address, and they keep changing.**
   - The same orchestrator sent from a new session id for nearly every message. Replies addressed to the previous
     id were accepted and queued for a session that no longer existed, because the hub checks a permanent
     id-to-machine table, not liveness (`src/hub/mod.rs:956`, `src/hub/store.rs:378-408`).
   - Leases are keyed by session id, so a restarted agent cannot take over its own leases (internals, section 7).
4. **Long messages were cut.**
   - The hub accepts 4,096 bytes, but every delivered message is cut to 2,000 escaped characters, including the
     daemon's own header (`src/text.rs:12,137`, `state.rs:196`), and `wormhole_log` cuts to 1,500
     (`src/daemon/log.rs:13`).
   - Instructions arrived truncated and had to be resent in pieces.

Two smaller facts matter too:
- `wormhole_log kind=request` matches only `wormhole_delegate`, so ordinary requests sent with `wormhole_send`
  are invisible as requests.
- Only the hub's event log plus one cursor per machine is durable; inboxes live in daemon memory
  (internals, section 3).

## Options considered

- **A. Patch in place.** Label send-only clients in `who`, bounce sends to dead sessions, add an unread notice,
  and tell people to use the channels flag. This is cheap. It keeps the session as the address, so failure 3
  remains, and its "reject sends to non-live sessions" rule would have bounced every legitimate reply to the
  orchestrator above. It also keeps channels as the only wake-up path.
- **B. Restructure the address, task and delivery model, borrowing proven concepts.** Explained under Decisions.
- **C. Adopt a standard wholesale (A2A 1.0.1 or MCP Tasks).** Both are current and well specified, but neither
  fits a hub of a few agents behind one Tailscale network:
  - A2A has no claim or lease, and no resume cursor (resubscribe returns a snapshot).
  - MCP 2026-07-28 removed sessions and `Last-Event-ID` replay, and moved tasks to an extension.
  - Claude Code will not register a channel server that negotiates 2026-07-28, so one wormhole server cannot be
    both an MCP Tasks server and a channel today. That last point is our inference from the docs, not a statement
    in them.

## Decisions

Option B. Each part below names the concept it borrows.

1. **Mailboxes are the address; sessions only consume them.** (Measured 2026-11-28 on Claude Code 2.1.332: `--resume` and `--continue` keep the session id, and `--fork-session` mints a new one. So ids change when an agent starts fresh sessions, as the orchestrator above does, not on resume.)
   - Every message and task goes to a durable mailbox: `user:<login>` (any of that person's sessions),
     `role:<name>@<repo>` (for example `role:ops@<repo>`, served by whichever session claims the role), or `all`.
   - `session:<id>` stays only as a delivery hint: if that session is gone, the message falls back to its owner's
     user mailbox, and the sender is told.
   - Every message carries a `thread` id (like A2A's `contextId`). The thread records its originating mailbox, and
     a reply goes back to that mailbox, never to a session, so it finds the conversation after a restart.
   - **Scope:** a `user:` mailbox is per user and per repository, as the team log already is (ADR 0002), so a
     user's sessions in other repositories don't see it. `user:<login>` with `repo=*` is an explicit opt-in.
   - **Fan-out:** a plain message to `user:` or `role:` is delivered to every live consumer of that mailbox, and
     each consumer acknowledges it separately. Requests (decision 4) are the opposite: work-queue semantics, where
     exactly one consumer claims them.
   - **Roles:** a role is held through a lease on `role:<name>@<repo>` with the existing lease rules (one holder,
     `request_transfer` to contest, TTL renewed by activity). Messages to a role with no holder wait in the role's
     mailbox, and the sender is told so.
2. **At-least-once delivery with acknowledgement, modelled on Redis Streams consumer groups.**
   - The hub keeps, per mailbox, a cursor and a pending list: message, consumer session, delivered-at, delivery
     count.
   - A message is acknowledged when the consuming session's tool call or hook output actually showed it to the
     agent. Pushing it is not acknowledgement.
   - **Who may consume and acknowledge:** only clients registered with an agent card (decision 5). A hook-only
     session with no card, which is how a fake-`SessionStart` script appears today, gets no mailbox, only its own
     `session:` queue. That queue is never drained by a `SessionStart` hook, so it can no longer swallow messages
     sent to a user or role. That closes failure 1 for every message addressed as this ADR asks. It does not stop
     a same-user process that registers a false agent card; see the limit in decision 5.
   - Unacknowledged messages are offered again after an idle timeout (default 10 minutes) to any live consumer of
     that mailbox. After a delivery cap (default 5) they are parked, and the sender gets a notice.
   - Receivers drop duplicates by sequence number (the existing "same seq means same message" rule).
   - Inboxes move from daemon memory into the hub's store, so a daemon restart loses nothing.
3. **Polling with a cursor is the floor; pushes only wake.**
   - The daemon pulls from its cursor. Channel push and Claude Code's cross-session inbox socket are wake-up hints
     only.
   - The channel server stays pinned at MCP 2025-06-18 or 2025-11-25, never 2026-07-28, with a test.
   - Each session reports in `who` as one of:
     - live: it acknowledged a wake-up probe within 60 s;
     - polling: it has a consumer but no working wake-up;
     - away: it has no consumer.
   - A sender to a mailbox with only polling consumers is told "will be seen at the consumer's next turn".
4. **Requests are tasks with a claim.**
   - `wormhole_send` with `kind=request`, and every delegation, creates a task. Its states are those of A2A:
     submitted, working, input-required, completed, failed, canceled, rejected.
   - Added on top: `claimed_by` with a lease expiry (default 30 minutes, renewed by activity), reusing the
     existing lease machinery. Exactly one session works a task.
   - An expired claim returns the task to its mailbox, and the sender is notified on every state change.
   - Terminal states are final. A follow-up is a new task in the same thread.
   - ADR 0001's single-session target becomes a mailbox target. The atomic lease hand-off stays.
   - **A claim is not a grant.** ADR 0001's trust model is unchanged. The claiming session's own daemon evaluates
     its local policy on that claim. A task offered again to a different consumer is evaluated again by that
     consumer's daemon. The level comes only from the receiver's grant, never from the request or the mailbox.
     ADR 0002's "only the target acts" becomes "only the claimant acts". Log copies and fan-out copies of a
     request grant nothing.
5. **Capabilities are declared at registration, issued by the daemon and enforced by the hub.**
   - A client registers with a card: kind (agent or service), owner, machine, repo, roles it may serve, whether it
     accepts tasks, and its maximum message size.
   - The daemon issues a per-client token for that kind. A new `wormhole notify --as <name>` command registers a
     service, which can only broadcast and post task results. It never consumes a mailbox and cannot hold leases.
   - The hub rejects consume, lease and task-claim calls from service tokens, and rejects direct addressing of a
     service with an error that names its owner.
   - Inference from the client's name is not used.
   - Honest limit: a process running as the same OS user can read the daemon's token store, so this stops mistakes
     and misrouting, not a hostile local process.
6. **A payload contract: never cut silently.**
   - Why 2,000 today: Claude Code caps a hook's injected context at 10,000 characters, and wormhole budgets 8,000
     per injection across all the messages it carries (`src/text.rs:9-12`). Hook injection therefore can't carry
     large messages whole, and the limit has to sit in delivery, not only in the send.
   - The send limit is 32 KiB of text, counted before escaping, with the daemon's header excluded. Anything larger
     is refused at send time, stating the limit.
   - **Delivery:**
     - a message that fits the injection budget is shown whole;
     - a longer one is shown as its first part plus "full text: `wormhole_read seq=N`". Tool results are not under
       the hook cap.
     - It counts as acknowledged only when the full text has been shown, either injected whole or read through
       `wormhole_read`.
   - `wormhole_log` returns full text on request (`full=true`).
   - Larger content goes as a reference: a git path, a commit or an artifact URL.
   - The 32 KiB figure is an engineering choice, well under the roughly 1,000,000 characters of Claude Code's
     cross-session messages. Slice 4 measures its context cost.
7. **Loop and flood guards.** Copied from Claude Code's cross-session messaging:
   - a per-sender rate limit;
   - identical repeats within 60 s are dropped;
   - each mailbox has a bounded queue that drops the oldest message and tells the sender.

## Consequences and migration

- **Wire protocol:** `Hello` gains a card, the hub gains mailboxes, pending lists and tasks tables, and the daemon
  loses its in-memory inbox. Capability flags in `Hello` (as ADR 0002 did with `team-log`) let old and new daemons
  coexist through one auto-update cycle (ADR 0003). Old daemons keep today's behaviour, and their sessions show as
  `legacy` in `who`.
- **Existing clients:** a fake-`SessionStart` notifier is registered as a legacy session for one release, then
  refused. The team's deploy notifier moves to `wormhole notify`; it has already been given a send-only task line as
  a stopgap.
- **Hosting:** the hub currently runs on a single team member's machine. The
  hub's store becomes the system of record for inboxes, so the host move (or a backup of the store) is a
  precondition of slice 2 going live.

## Slices

1. **Kinds and mailboxes:** client cards and tokens, `wormhole notify`, `user:` and `role:` mailboxes, threads,
   fallback from a dead `session:` to its owner, and the bounce for services. Tests:
   - a fake hook plus a non-Claude client cannot consume;
   - a reply to a dead session reaches its owner's mailbox;
   - a send to a service is refused, naming its owner.
2. **Delivery:** the hub-side pending list, acknowledgement on display, redelivery and parking, the cursor-pull
   floor, live/polling/away status, and an experiment on channels in `--bg` sessions and on the inbox-socket wire
   format. Tests: kill the daemon between delivery and acknowledgement, and the message is delivered again exactly
   once.
3. **Tasks:** states and claims, notices to the sender, migration of `wormhole_delegate` onto tasks, and
   `kind=request` in the log.
4. **Payload:** the 32 KiB limit with refusal, chunking and full-text log reads.

## Evidence and its limits

- **Grounded in code:** failure mechanisms 1, 3 and 4, and the durability facts. The phantom re-registration case
  is a trace through the code and has no test.
- **Grounded in primary documentation:** A2A states and its missing claim and resume, MCP 2026-07-28 removing
  sessions, Claude Code channel semantics, and Redis Streams semantics.
- **Measured 2026-11-28:** session ids survive `--resume` and `--continue` (Claude Code 2.1.332).
- **Not established, and to be measured in slice 2 before decisions 2 and 3 freeze:**
  - Whether channels work in `--bg` sessions. The docs are silent. An attempt on 2026-11-28 to start a
    background session with the development-channels flag from a non-interactive shell never produced a session
    (control socket missing), so this is still open.
  - The inbox-socket message format (undocumented).
  - Whether `/clear` keeps the session id.
- **Chosen, not measured:** the defaults (10-minute redelivery, a cap of 5, 30-minute claims, 32 KiB). Each slice
  states its measurement.
- **Not compared:** NATS JetStream and AGNTCY.
