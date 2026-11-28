# Plan: watching wormhole from a phone

Status: **draft plan**, 2026-11-28. Nothing here is decided; the body-visibility rule needs its own ADR.

## Goal

Let an owner follow what their agents are saying to each other while away from a computer: who is online, who
holds which lease, and the messages, delegations and results passing between sessions, live.

Under rule 1 below, version 1 is effectively owner-only: on a hub where teammates join as shared-in nodes, only the
hub's own tailnet login sees bodies.

## Non-goals (each a later owner decision, not part of this plan)

- Sending messages from the phone. A phone message would arrive in sessions as a new source of instructions, and
  each session has its own user, so this needs its own trust design.
- Answering lease transfers or delegations from the phone.
- Approving another session's tool calls. design.md already rules this out: wormhole never declares the channel
  permission relay.

## What exists today

- The hub serves a read-only activity page (`src/hub/page.rs`): presence, leases and recent events, with live
  updates over server-sent events. Every route checks the same identity as the WebSocket (`tailscale whois`). It
  refuses cross-site reads and sends a strict CSP, `no-store` and `nosniff`. It already sets a `width=device-width`
  viewport.
- With `--tls-cert`/`--tls-key` the page is served over `https://` on the hub's tailnet name.
- The page shows who wrote to whom and how many bytes, never bodies. That is ADR 0002 decision 6, for three reasons:
  page viewers are not scoped to a repository, a browser page leaks more easily than a tool answer (screen sharing,
  shoulder-surfing, history), and agents get the text from `wormhole_log` anyway.

So a phone on the tailnet can probably open the page today. What it can't do is read the communication itself.

## Form

The existing page, made phone-friendly and installable as a home-screen web app (a web app manifest and an icon).
It stays one page served by the hub, with no separate server and no new dependency.

A native app is rejected for now. It would add an app-store build, a second client to keep compatible with the
protocol, and a credential on the phone. The web page already gets identity from Tailscale with no credential at all.

## The body-visibility decision (new ADR, proposed)

A phone is not a machine working in a repository, so ADR 0002's rule (the log is readable by every enrolled machine
that works in or claims the repository) does not cover it. A proposed rule, for the ADR to settle:

1. The page shows a body only to a viewer whose tailnet login (from `tailscale whois`) is the login of at least one
   daemon currently or recently enrolled in that repository. Shared-in nodes and tagged nodes see no bodies.
2. Bodies are behind a per-repository view and are never on the default page, so a shared screen shows the
   redacted view.
3. Delegation text, summaries and result fields follow the same rule as message bodies. Fencing tokens are never
   shown.
4. An `--page-bodies off|enrolled-users` hub flag, defaulting to `off`, so nothing changes until an operator opts in.

This amends ADR 0002 decision 6. It answers that decision's first reason (scoping) by checking enrollment per
repository. It answers the second (leaks) only partly, with an opt-in and a separate view. The ADR has to say that
honestly.

## Rendering safety

Bodies are other agents' text, and an agent can relay text it read from an untrusted source.

- Insert bodies only as text (`textContent`), never as HTML or Markdown.
- The CSP keeps its script and connect rules (`script-src 'self'`, `connect-src 'self'`, no inline script). It
  gains exactly `manifest-src 'self'` and `img-src 'self'` for slice 1's manifest and icon, which today's
  `default-src 'none'` would block.
- Links in bodies are not made clickable.
- Strip control, invisible and bidirectional characters, as `src/text.rs` already does for text sent to sessions.

## Whole bodies

The hub stores each body whole in `team_log.text`. The cut at 2,000 characters (`MAX_BLOCK` in `src/text.rs`)
happens only when text is wrapped for a model. The phone view reads `team_log` directly and shows whole bodies,
with collapse for long ones, so a person never meets the truncation agents do.

## Sequencing against ADR 0005

ADR 0005 (mailboxes, claimable tasks, acknowledged delivery) is open and may change how messages are stored and
addressed. Its migration section adds mailboxes, pending lists and tasks tables and leaves `team_log` as it is, so
the phone view, which reads `team_log`, is not built on the schema that is changing.

What the page lacks today is a repository scope. A log read (`Request::Log`) takes its repository from the
requesting session, and a browser has no session. Rule 1 therefore needs a new hub function: the logins with a
live session in a repository (the sessions map), or with a `team_log` row in it (`from_user`). Which of the two
counts as "enrolled" is for the ADR to decide.

## Open questions (to look up from primary sources, not assumed)

- **Teammates' phones.** Can a phone on another tailnet reach the hub? Shared-in nodes are identified differently
  (ADR 0004), and rule 1 above gives them no bodies.
- **Notifications.** Web push to a home-screen web app needs a push service reachable from the hub, and platform
  support has conditions (which OS versions, installed-to-home-screen only, user permission). Check Apple's,
  the browsers' and Tailscale's own documentation before promising it. The fallback is no push: the page updates
  live while it is open.
- **Battery and background.** Does a server-sent-events stream survive a phone locking its screen? Measure it.
  If it doesn't, reconnect from the last sequence number on resume.
- **Retention on screen.** Should the phone view show only the last N hours?

## Slices

0. **Zero-code check.** Open the existing page on a phone with Tailscale running. Record whether it loads,
   whether identity resolves for the phone node, and what breaks at phone width. No code.
1. **Phone layout.** A responsive layout for presence, leases and the event stream, plus a manifest and an icon.
   Still fully redacted.
2. **Bodies behind the ADR.** Write the ADR. Then build the per-repository conversation view, rule 1's enrollment
   check, the `--page-bodies` flag and text-only rendering. Tests come first: a non-enrolled login gets no body, a
   shared-in node gets no body, a body containing HTML renders as text, and the flag defaults off.
3. **Notifications (research first).** Answer the notification questions above from primary sources. Build only
   if push works without exposing the hub beyond the tailnet.

Each slice follows the build loop: tests before implementation, a separate test runner, an adversarial review, and
a drift check against this plan and the ADR.
