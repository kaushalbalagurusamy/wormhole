# Protocol research for the wormhole redesign

As of: all pages fetched 2026-11-27 (the system clock's date; the brief said 2026-11-28). Primary sources only.
"Unverified" marks anything the fetched pages did not state. Field names come from the pages via a summarising fetcher; A2A names were re-checked against the raw `specification/a2a.proto` at tag v1.0.1 (https://raw.githubusercontent.com/a2aproject/A2A/v1.0.1/specification/a2a.proto, fetched 2026-11-27; proto uses snake_case, e.g. `supported_interfaces`, `security_requirements`).

## Pinned versions

| Source | Version pinned | Evidence |
|---|---|---|
| A2A | Spec page shows **1.0.0**; latest release tag **v1.0.1** (changelog 2026-05-26, tag page 28 May). v1.0 first stable, March 2026 | https://a2a-protocol.org/latest/specification/ ; https://github.com/a2aproject/A2A/releases ; https://aaif.io/blog/a2a-joins-aaif (2026-08-17) |
| MCP | **Current = 2026-07-28.** Chain verified: 2025-06-18 → 2025-11-25 (added experimental tasks, SEP-1686; SSE polling by server disconnect, SEP-1699; icons; URL elicitation; OIDC discovery) → 2026-07-28 (stateless, see §2). 2025-11-25 and earlier are handshake-based | https://modelcontextprotocol.io/specification/versioning ; https://modelcontextprotocol.io/specification/2026-07-28/changelog ; https://modelcontextprotocol.io/specification/2025-11-25/changelog |
| MCP Tasks | Official extension `io.modelcontextprotocol/tasks` (moved out of core in 2026-07-28). Extension version string not stated on the page | https://modelcontextprotocol.io/extensions/tasks/overview (the normative spec lives in github.com/modelcontextprotocol/ext-tasks, **not fetched**) |
| Claude Code channels | Research preview; flag syntax and protocol "may change" | https://code.claude.com/docs/en/channels ; https://code.claude.com/docs/en/channels-reference |
| Claude Code cross-session messaging | v2.1.224+ (macOS/Linux), v2.1.234+ (Windows) | https://code.claude.com/docs/en/cross-session-messaging |
| Redis Streams | XAUTOCLAIM since 6.2.0; deleted-entry cleanup 7.0; XNACK since 8.8.0 (not on Redis Software/Cloud) | https://redis.io/docs/latest/develop/data-types/streams/ ; https://redis.io/docs/latest/commands/xautoclaim/ ; https://redis.io/docs/latest/commands/xnack/ |

---

## 1. A2A (Agent2Agent) 1.0.x

Source: https://a2a-protocol.org/latest/specification/ (fetched 2026-11-27, read in three parts).

**(A) Addressing**
- The address of an agent is its **Agent Card**, discovered at `https://{server_domain}/.well-known/agent-card.json`; the card's `supportedInterfaces` (ordered, first preferred) gives the endpoints.
- A **Task** has `id` (required), `contextId`, `status` (TaskStatus: state, optional message, optional timestamp), `artifacts`, `history`, `metadata`.
- **`contextId`** groups tasks and messages into one conversation. The agent may mint one and must return it; it may accept a client-supplied one but must reject (not replace) one it cannot honour. A message whose contextId conflicts with its task's must be rejected. The agent may expire contexts if documented.
- **Replies to a restarted party:** the spec has no per-agent mailbox. Agent-to-client delivery after a client goes away is via a **push notification config** (a webhook URL the client registers per task). A client that restarts can re-find work via `GetTask` / `ListTasks` (filters seen: `contextId`, `status`, `pageSize` 1–100, `pageToken`, `historyLength`) or `SubscribeToTask`.

**(B) Task lifecycle**
- `TaskState`: `TASK_STATE_UNSPECIFIED`, `SUBMITTED`, `WORKING`, `INPUT_REQUIRED`, `AUTH_REQUIRED`, `COMPLETED`, `FAILED`, `CANCELED`, `REJECTED` (all prefixed `TASK_STATE_`).
- Terminal: COMPLETED, FAILED, CANCELED, REJECTED. Interrupted: INPUT_REQUIRED, AUTH_REQUIRED.
- Terminal tasks never restart: sending to or subscribing to one returns `UnsupportedOperationError`. Follow-up work is a **new task in the same contextId**; the client cannot choose the new taskId.
- Only the server (agent) moves states. The client's levers: send a message (answers input-required), `CancelTask`.
- **Cancel** is a request; success not guaranteed. Returns the updated Task; `TaskNotCancelableError` if already terminal; idempotent, though after purge may return `TaskNotFoundError`.
- **No claim/assignment concept**: a task belongs to the agent that received it. No task expiry/TTL field found (unverified; not in the parts read).

**(C) Delivery**
- Streaming: `SendStreamingMessage` and `SubscribeToTask` return SSE streams of `StreamResponse` (one of `task`, `message`, `statusUpdate`, `artifactUpdate`). Events are "linearly ordered"; implementations SHOULD avoid reordering.
- `TaskStatusUpdateEvent`: `taskId`, `contextId`, `status`, `metadata` (no `final` flag in 1.0). `TaskArtifactUpdateEvent`: adds `artifact`, `append`, `lastChunk` (chunked artifacts).
- **Resume: no cursor.** No `Last-Event-ID`/offset; resubscribing starts with the current Task snapshot. The spec warns a client may miss updates while disconnected and that messages are not a reliable delivery channel. (There is no method called "resubscribe" in 1.0; it is `SubscribeToTask`.)
- **Push notifications**: config fields `id`, `taskId`, `url` (required), `token`, `authentication` (AuthenticationInfo), `tenant`. Methods Create/Get/List/Delete `TaskPushNotificationConfig` (Delete idempotent). Requires `capabilities.pushNotifications: true`.
- Push semantics: agent POSTs `StreamResponse` with `Content-Type: application/a2a+json`; agents MUST attempt delivery **at least once**, MAY retry with exponential backoff, MAY stop after N consecutive failures, SHOULD use 10–30 s timeouts. Client MUST return 2xx (that is the ack), SHOULD process idempotently ("duplicate deliveries may occur"), MUST check the taskId is one it expects.

**(D) Identity / capabilities**
- AgentCard required: `name`, `description`, `supportedInterfaces`, `version`, `capabilities`, `defaultInputModes`, `defaultOutputModes`, `skills`. Optional: `provider`, `documentationUrl`, `securitySchemes`, `securityRequirements`, `signatures`, `iconUrl`.
- `AgentCapabilities`: `streaming`, `pushNotifications`, `extensions`, `extendedAgentCard` (moved here from top level in 1.0).
- `AgentSkill`: required `id`, `name`, `description`, `tags`; optional `examples`, `inputModes`, `outputModes`, `securityRequirements`.
- Verification: `signatures` holds JWS (RFC 7515); protected header MUST have `alg`, `kid`, MAY `jku`. Client strips defaults and `signatures`, canonicalises with JCS (RFC 8785), verifies; SHOULD verify at least one signature.
- Push security (§13.2): agent MUST send credentials on webhooks; SHOULD validate webhook URLs against SSRF (reject private ranges, localhost, link-local); client MUST validate authenticity; tokens single-purpose, rotated. Replay protection (timestamps/nonces) not specified.
- Size limits: none numeric; §13.4 says agents SHOULD set limits on message size, file size and request complexity.

## 2. MCP (Model Context Protocol)

Sources: https://modelcontextprotocol.io/specification/versioning ; .../2026-07-28/changelog ; .../2025-11-25/basic/transports ; https://modelcontextprotocol.io/extensions/tasks/overview (all fetched 2026-11-27).

**Revisions.** Current is **2026-07-28**; 2025-11-25 and earlier are "handshake-based". 2026-07-28 major changes relevant here:
1. **Protocol-level sessions and `Mcp-Session-Id` removed.** Cross-call state uses server-minted handles passed as tool arguments (SEP-2567).
2. **Stateless:** no `initialize` handshake; each request carries `io.modelcontextprotocol/protocolVersion` and `.../clientCapabilities` in `_meta`. New mandatory `server/discover` (SEP-2575).
3. HTTP GET endpoint and `resources/subscribe` replaced by **`subscriptions/listen`** (one long-lived POST-response stream, opt-in per notification type, tagged with `io.modelcontextprotocol/subscriptionId`).
4. **SSE resumability removed:** no `Last-Event-ID`, no SSE event IDs. "A broken response stream loses the in-flight request; clients MUST re-issue it as a new request with a new request ID."
5. Server-initiated requests (sampling, elicitation, roots) replaced by **Multi Round-Trip Requests**: result `resultType: "input_required"` with `inputRequests`; the client retries with `inputResponses`.
6. Tasks moved to the `io.modelcontextprotocol/tasks` extension.

**Streamable HTTP in 2025-11-25 (for comparison; this is the handshake-based revision a channel server must stay on, see §3):** server MAY assign `MCP-Session-Id` at init; after it ends a session it MUST return 404 and the client MUST re-initialise. Resumability: server MAY put SSE `id`s on events, globally unique within the session, acting as a **per-stream cursor**; client resumes with HTTP GET + `Last-Event-ID`; server MAY replay only that stream's messages. Disconnection is not cancellation. Server can close the connection and send `retry` to make clients poll.

**(A) Addressing:** client↔server only; no agent-to-agent addressing. In 2026-07-28 there is no session to address; the durable handle is a task ID or a server-minted handle.
**(B) Task lifecycle (extension):** statuses `working`, `input_required`, `completed`, `failed`, `cancelled`; last three terminal and immutable. The **server** decides per request to return a task (`resultType: "task"`, `taskId`, `status`, `ttlMs`, `pollIntervalMs`; "durably created before the response is sent"). Client methods: `tasks/get` (poll), `tasks/update` (answer `inputRequests`), `tasks/cancel` (cooperative: may still end non-cancelled). `tasks/list` and blocking `tasks/result` were removed. No claim concept. Expiry via `ttlMs` (exact expiry semantics in ext-tasks repo, not read: unverified).
**(C) Delivery:** poll by default; optional push via `notifications/tasks` on `subscriptions/listen`, each carrying full task state. Clients SHOULD persist task IDs to resume after a crash. No ack/redelivery at the protocol level in 2026-07-28.
**(D) Identity/capabilities:** `server/discover` returns versions, capabilities (incl. `extensions`), identity; clients SHOULD send `io.modelcontextprotocol/clientInfo` per request. Verification is via the OAuth authorization spec (not studied here).

## 3. Claude Code channels (and the native alternative)

Sources: https://code.claude.com/docs/en/channels ; https://code.claude.com/docs/en/channels-reference ; https://code.claude.com/docs/en/mcp ; https://code.claude.com/docs/en/agent-view ; https://code.claude.com/docs/en/cross-session-messaging ; https://code.claude.com/docs/llms-full.txt (all fetched 2026-11-27).

**Contract.**
- Server declares `capabilities.experimental['claude/channel']: {}`; stdio transport only ("Claude Code spawns it as a subprocess and communicates over stdio").
- Emits `notifications/claude/channel` with `content` (string) and `meta` (Record<string,string>; keys letters/digits/underscore only, others "silently dropped"). Arrives as `<channel source="<server name>" k="v">content</channel>`.
- Replies are an ordinary MCP tool the server exposes. Optional `claude/channel/permission` capability relays approval prompts (`notifications/claude/channel/permission_request` → `notifications/claude/channel/permission` with `request_id`, `behavior`).
- Flags: `--channels plugin:<name>@<marketplace>` (allowlist only); `--dangerously-load-development-channels plugin:... | server:<name>` for unlisted servers, after a confirmation dialog. Neither shows in `claude --help`. Org policy `channelsEnabled` / `allowedChannelPlugins`; Pro/Max/Ultra without an org skip these.
- **Status: research preview.** Requires claude.ai or Console auth; not on Amazon Bedrock, Google Cloud's Agent Platform or Microsoft Foundry.

**Delivery semantics (quoted).** "Claude Code doesn't acknowledge notifications. The `await` ... resolves when the message is written to the transport." Unregistered or policy-blocked: "drops the events silently". Events queue and are processed in order; several arriving while busy are delivered together next turn. "Events only arrive while the session is open."

**Headless / background.**
- `-p`: the development flag is **ignored** in `-p` and the Agent SDK, "and the channel doesn't register". `--channels` with `-p` is described (interactive tools disabled), so allowlisted channels appear to work in `-p`; custom ones do not.
- `--bg` / agent view: the carry-through list is `--mcp-config`, `--strict-mcp-config`, `--settings`, `--setting-sources`, `--add-dir`, `--plugin-dir`, `--fallback-model`, `--allow-dangerously-skip-permissions`. `--channels` and the development flag are not listed. The CLI-reference rows for both flags, the agent-view Limitations section and its version history are also silent (checked in llms-full.txt). The dev flag "prompts for confirmation, so it takes effect in interactive sessions". **Docs silent: whether channels work in `--bg` sessions needs an experiment.** Also: the supervisor stops an idle, unattached background process after about an hour (pin with Ctrl+T); it resumes on next reply.

**Protocol revision requirement (important).** On the v2 MCP client runtime, "a channel server that negotiates MCP protocol revision 2026-07-28 can't deliver channel messages, so Claude Code doesn't register it as a channel." On v2, Claude Code asks HTTP and stdio servers for that revision. **v2 is already the default for ordinary claude.ai sessions**: "In sessions where it fetches feature flags, it uses the v2 runtime on Claude Code v2.1.232 or later" (and from v2.1.274 also on Bedrock, Claude Platform on AWS, Google Cloud's Agent Platform, Foundry, gateway sign-ins, and telemetry-off sessions). So this hits the team today if wormhole's server (or its SDK) ever advertises 2026-07-28. Escape hatches: `MCP_PROTOCOL_NEGOTIATION=legacy` (all servers on the old handshake) or `MCP_SDK_GENERATION=v1`; Anthropic can also pin a server via a feature flag. Source: https://code.claude.com/docs/en/mcp#mcp-client-runtimes. Conversely MCP Tasks in Claude Code need v2.1.304+ **and** revision 2026-07-28. *Inference (not stated in the docs):* one MCP server cannot be both a channel and a Tasks server today, so a wormhole channel server must stay on ≤2025-11-25.

**Native alternative: cross-session messaging** (not a channel; relevant because it addresses sessions and works headless).
- Tools `ListAgents` / `SendMessage`; each session binds an **inbox socket** (Unix socket, path in `CLAUDE_CODE_MESSAGING_SOCKET`, per-session `CLAUDE_CODE_MESSAGING_TOKEN`; first line `{"type":"auth","token":"..."}`). `claude -p` sessions bind one too (not `--bare`). The message line format a script must send after auth is **not documented** (unverified).
- Delivery: read between tool calls during a turn; an idle session starts a new turn. Inbound policy `crossSessionInbound` = `accept | hold | refuse`; default depends on both sessions' permission modes (a bypass-mode receiver holds messages from non-bypass senders for approval; `dialogExpiry` default 5 min). Hold queue max 100 (drops oldest); at most 50 accepted messages queued; ~1,000,000-character cap per same-machine message; burst and loop throttling.
- Cross-machine only via Remote Control through Anthropic servers (claude.ai login); `offline` targets get the message after reconnect. `notify_when_idle` gives one notice when a local session goes idle (12 h expiry).
- Plain text only. Sessions are addressed by name (from `--name`/`/rename`) plus a short id when ambiguous.
- **Scope: only your own sessions** (same OS user locally; same claude.ai account via Remote Control across machines). It cannot carry messages between teammates, so at most it is a local last hop from a wormhole daemon into a session, never a replacement for the hub.

## 4. Durable-stream reference: Redis Streams consumer groups

Sources: https://redis.io/docs/latest/develop/data-types/streams/ ; https://redis.io/docs/latest/commands/xautoclaim/ (fetched 2026-11-27). NATS JetStream was tried first; its consumers page did not carry the AckWait/MaxDeliver defaults, so it is not used.

- **(A) Addressing:** stream key = mailbox; consumer group = logical subscriber (e.g. a role); consumer name = the concrete worker. A restarted worker that reuses its **consumer name** gets its own unacked history.
- **Cursor:** `XGROUP CREATE key group $|0` sets the group's last-delivered ID ("first ID never consumed"). `XREADGROUP ... >` returns only never-delivered entries and advances the group cursor; any explicit ID (e.g. `0`) returns "the history of pending messages" for that consumer and never new ones. Recovery recipe: on start, read with `0` until empty, then switch to `>`.
- **(B) Claim / lifecycle:** delivery puts an entry in the group's **Pending Entries List (PEL)** owned by that consumer. `XACK` removes it. `XPENDING` shows per-entry owner, idle ms and delivery count. "Otherwise the server will leave the messages pending forever and assigned to the old consumer." `XCLAIM`/`XAUTOCLAIM key group consumer min-idle-time start [COUNT n] [JUSTID]` transfer entries idle longer than `min-idle-time`; claiming resets idle time, so only one consumer wins at a time. `XAUTOCLAIM` returns a scan cursor (`0-0` when done) and IDs of entries trimmed/deleted meanwhile (removed from the PEL, Redis 7.0+). `XNACK` releases entries back with delivery time 0 (immediately claimable).
- **(C) Delivery:** **at-least-once**: "we might process a message multiple times or one time". Each claim (without JUSTID) increments the delivery counter; "messages that cannot be processed ... will exhibit high attempted delivery counts that can be detected by monitoring": the dead-letter decision is the application's. Durability depends on persistence/replication settings (the doc's section exists; its text was not in the parts read: unverified details).
- **(D) Identity:** none at the stream level (ACLs only).

## 5. Newer 2026 agent-coordination sources

- **ACP (IBM/BeeAI) merged into A2A** in August 2025. IBM's page banner: "ACP is now part of A2A under the Linux Foundation!" with a migration guide (https://research.ibm.com/projects/agent-communication-protocol). AAIF post, 2026-08-17: A2A joins the Agentic AI Foundation as a hosted project; v1.0 shipped March 2026 with multi-protocol bindings, version negotiation, multi-tenancy, signed agent cards (https://aaif.io/blog/a2a-joins-aaif).
- AGNTCY and other "agent mailbox" specs: **not researched** (no primary source fetched).

## Not covered

NATS JetStream (page lacked defaults), AGNTCY, the normative ext-tasks spec (task TTL/expiry details), Redis persistence/replication text, A2A webhook replay protection (spec silent), the inbox-socket message format (docs silent), and channels under `--bg` (docs silent).
- The most relevant 2026 primary source for coding agents is Claude Code's own cross-session messaging (section 3).

---

## Comparison

| | A: addressing / restart | B: task lifecycle | C: delivery | D: identity / capabilities |
|---|---|---|---|---|
| **A2A 1.0.x** | Agent Card URL; `taskId`; `contextId` = thread. No mailbox; client re-finds via GetTask/ListTasks or a webhook | 9 states incl. input/auth-required, rejected; terminal is final; follow-up = new task in same context; cancel is best-effort; no claim, no TTL found | SSE ordered, **no resume cursor**; push webhook at-least-once, 2xx = ack, optional backoff retry, idempotent receiver | Agent Card with skills/capabilities, JWS-signed (JCS); securitySchemes; push creds + SSRF rules |
| **MCP 2026-07-28** | No sessions; durable handle = taskId or server-minted handle | Tasks ext: working / input_required / completed / failed / cancelled; server-created; `ttlMs`; cooperative cancel | Poll `tasks/get` (`pollIntervalMs`) or `notifications/tasks` via `subscriptions/listen`; **Last-Event-ID removed**; broken stream = re-issue | `server/discover` (versions, capabilities, extensions); per-request clientInfo |
| **MCP 2025-11-25** | `Mcp-Session-Id` (404 → re-init) | experimental core tasks (SEP-1686; superseded) | SSE event ids as per-stream cursor, GET + `Last-Event-ID`, server MAY replay | `initialize` handshake |
| **CC channels** | Per-session stdio server; no address beyond the session it runs in | none | Fire-and-forget, no ack, dropped silently if unregistered, batched while busy, only while session open; needs ≤2025-11-25 | `claude/channel` capability + allowlist/dev flag + org policy; sender gating is the server's job |
| **CC cross-session messaging** | Session name (+ short id), inbox socket; cross-machine via Remote Control; own sessions only | none (one-shot idle notice) | Between tool calls or new turn; accept/hold/refuse; queue 50 / hold 100; ~1M chars; no ack beyond send result | OS-user socket perms + per-session token; permission-mode class |
| **Redis Streams** | Stream key + group + consumer name; restart reuses name to get own PEL | Pending → acked; ownership moves by XCLAIM/XAUTOCLAIM after idle; XNACK | At-least-once; group cursor + PEL; delivery counter; app-level DLQ | ACLs only |

## Concepts worth borrowing for a small hub with a handful of agents

1. **Address a durable owner, not a session.** A mailbox per person/role (Redis "group") with a session as a replaceable consumer, plus a **thread id** like A2A `contextId` that every reply carries. A restarted session re-attaches by role name and drains its pending list first (Redis "read 0, then >").
2. **Per-consumer cursor + explicit ack + redelivery after idle.** Hub keeps last-delivered seq per mailbox and a pending set with owner, delivered-at and delivery count. Ack on tool-visible handling; re-offer after an idle timeout (AckWait / min-idle-time analogue); park after N attempts. This replaces "best effort at next tool call" with at-least-once; receivers dedupe by seq (wormhole's existing "same seq = same message" rule already fits).
3. **Task states with a claim.** Take A2A's vocabulary (submitted, working, input-required, completed, failed, canceled, rejected) and add what A2A lacks: **claimed-by + lease expiry**, so an unclaimed or expired delegation returns to the pool. Terminal stays terminal; follow-ups are new tasks in the same thread. Cancel is a request, not a guarantee.
4. **Poll as the floor, push as an optimisation.** MCP 2026-07-28 and A2A both treat streams as lossy; MCP removed `Last-Event-ID` entirely. The daemon should poll the hub with its cursor and treat a channel push or socket post only as a wake-up.
5. **Don't depend on channels alone.** They are research preview, unacked, drop silently, ignore the dev flag in `-p`, are not listed as carried into `--bg`, and break if the server negotiates 2026-07-28 (keep `MCP_PROTOCOL_NEGOTIATION=legacy` or pin the server to 2025-11-25). Evaluate Claude Code's **inbox socket** as a second, local-only wake-up path from the daemon into a session; it also works in `-p` (wire format undocumented: needs an experiment; inbound `hold` rules apply to bypass-mode sessions; it reaches only the same user's sessions, so the hub stays).
6. **Capability card per agent.** A small A2A-style card on join: name, owner, machine, skills/tags, accepts-delegation, max message size, protocol version. Signing (JWS) is probably overkill for a handful of teammates; a hub-issued token per daemon is enough.
7. **Size limits and chunking.** Set an explicit cap (Claude Code's local cap is about 1M chars; A2A only says "set limits"). Larger payloads go as an artifact reference (a git path or blob), or chunked with A2A's `append` / `lastChunk` pattern.
8. **Throttle loops.** Copy Claude Code's guards: per-sender rate limit, drop identical repeats in a short window, bounded queue that drops oldest with a notice.
