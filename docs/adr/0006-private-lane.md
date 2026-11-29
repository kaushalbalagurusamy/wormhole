# ADR 0006 (draft): a private lane for sensitive messages

Status: draft for owner review, 2026-11-28. Read against `origin/main` 7c5707c (local `main` is 694012a, before ADR 0004) and the ADR 0005 branch. Nothing was built or run. Placeholders: `<login>`, `<machine>`, `<hub-host>`.

Requirement (owner, verbatim): "private logs that are encrypted in wire and at rest for more sensitive work ... Remember these are trusted machines only."

## Context: what happens to a message today

- **Transport.** One WebSocket from daemon to hub. It is plaintext on loopback, a Tailscale address or `*.ts.net`, where WireGuard encrypts the path; anything else needs verified TLS (`src/tls.rs:1-7,29-48`).
- **Identity.** `tailscale whois` on the peer address gives `user@machine`; no tokens, nothing from the payload (`src/hub/identity.rs:27,91` on origin/main; `docs/design.md:39`).
- **Stored for good.** `Send` writes the body into `events` (`src/hub/mod.rs:940-966`, `src/hub/store.rs:45-53`), never pruned (`docs/design.md:239`).
- **Readable by the team.** The body also goes to `team_log` (`hub/mod.rs:973`) for 10,000 rows or 30 days (`hub/mod.rs:47-48`). Any session reads its repository's log, and the repository is self-reported, so "any enrolled machine can read any repository's log" (ADR 0002 decisions 2 and 5).
- **Pushed into context.** The daemon injects the body through hooks and the channel (`src/daemon/state.rs:77-85,182-221`).

## 1. Threat model

"Trusted machines only" means every member machine and its OS user are trusted; the hub host is trusted to run the code, not to hold secrets in its files.

| Protected against | How |
|---|---|
| The hub's database, its WAL, backups, a host move | The hub only ever holds ciphertext |
| Other sessions, `wormhole_log`, the activity page | No body anywhere but the recipient machines |
| An on-path device when TLS is off | End-to-end, independent of transport |
| Transcript spill by accident | Never injected; read only by an explicit tool call, file-out by default |
| Accidental relay (wrong address, old peer) | Fail closed at send |

**Not protected:**
- A compromised member machine, or any process running as the same OS user. It can read the key file as it can the hook token today (ADR 0005 decision 5).
- A hub that actively lies. The hub is the key directory, so it could hand out its own key. Pinning (section 2) makes that a refused send after first contact; first contact is trusted unless the fingerprint is checked out of band.
- Metadata. The hub and the team still see sender, recipient user and machines, ciphertext size, time, expiry and whether it was read.
- Past messages after a key leak. Keys are static, so there is no forward secrecy; deletion and rotation are the mitigations.
- The reading agent's own transcript and model provider, once it asks for the value in context.

## 2. Wire and keys

**Decision: end-to-end, sender daemon to recipient daemon. The hub relays and stores ciphertext only.** Hop-by-hop TLS plus an encrypted database was rejected: the database key would sit beside the database and its backups.

- **Keypair per machine**, one X25519 keypair per daemon, matching the identity grain `user@machine`. The private key lives in the daemon's 0700 directory as a 0600 file, created like `hook-token` (`src/daemon/sock.rs:88-139`).
- **Publishing.** A daemon sends `KeyPublish {public}` after `Welcome`. The hub stores `(user, machine, public, first_seen)` under the whois identity, never under a claimed one. `Keys {to}` takes the target and returns each `user@machine` it resolves to with its key; for `session:<id>` that is the one bound machine, which only the hub knows (`store.rs:399`).
- **Pinning: trust on first use, with owner-visible fingerprints.** Each daemon pins every `user@machine` key it uses, as sender or recipient, in a local file. A changed key refuses the send, or the open, until the owner runs `wormhole keys accept <login>@<machine>`. `wormhole keys` prints fingerprints for comparing out of band. A send that seals for a machine pinned for the first time says so in its reply. The mismatch stop is the only check on the directory.
- **Rotation and revocation.** `wormhole keys rotate` makes a new pair and publishes it; undelivered items for the old key are dropped and their senders told. The hub is not told when a node leaves the tailnet, so revoking is explicit: `wormhole hub revoke-key <login>@<machine>` on the hub host deletes the key row and its undelivered items.
- **Sealing.** The body is sealed once per recipient machine with an authenticated box (sender static key, recipient static key, random nonce). No shared content key, so one recipient cannot forge to another. A header `{id, from, to, expires}` is bound to the ciphertext (`id` is random and made by the sender, `expires` an absolute time; the hub's sequence number is only the handle), inside the sealed plaintext, because the chosen box takes no associated data (section 5). The recipient daemon rejects a mismatch with the hub's envelope.
- **Recipients are fixed at send.** This is the one place the lane departs from ADR 0005:

| Address | Sealed for | ADR 0005 behaviour that does not apply |
|---|---|---|
| `session:<id>` | The one machine the id is bound to | No fallback to the user mailbox on other machines; any session of that user on that machine may read |
| `user:<login>` | Every machine of that user with a published key; the reply lists them | A device that joins later gets nothing; redelivery goes only to those machines |
| `role:`, `all` | Refused, with an error naming `session:` and `user:` | A role's holder can change after sealing |

## 3. At rest and in context

- **Hub.** A new table `private_items (id, ts, from_*, to_user, to_machine, expires, burn, ct BLOB)`, one row per recipient machine. The `events` row carries id, addresses, size and expiry, never ciphertext, because `events` is never pruned.
- **Expiry.** `ttl_seconds` defaults to 24 hours, at most 7 days; the existing sweep (`hub/mod.rs:696`) deletes expired rows. `burn` (default on) deletes a machine's row when that machine acknowledges a read. Deletion is a `DELETE` with `PRAGMA secure_delete = ON`; WAL frames and earlier backups still keep ciphertext.
- **Daemon.** Keeps no copy of its own. It fetches and decrypts on read. A file-out is written before the acknowledgement, so burn cannot lose it, and is deleted at the item's expiry and at daemon start.
- **Excluded.** The team log gets one metadata row (kind `private`, empty text, no ciphertext); `wormhole_log` and any search can return nothing more.
- **What the agent sees.** A notice only: "Private item 4812 from `<login>@<machine>`, 96 bytes, expires 14:00 UTC. Read it with wormhole_read_private." No body is ever placed in hook context or a channel push.
- **Both ends spill by default, so both get a file path.** Otherwise the plaintext sits in the sender's tool arguments and the reader's tool result.
  - Send: `body_file` reads the secret from a file the agent never printed.
  - Read: the default writes a 0600 file under the daemon directory and returns its path; `inline=true` returns the text.
- `PostToolUse` posts every tool's input and output to the daemon (`src/install.rs:18`); the daemon must drop wormhole's own private tool payloads unread.

## 4. API

A new request and event kind, not a `private=true` flag on `Send`: `Request` ignores unknown fields (`proto.rs:65-66`), so an old hub would log a flagged send as an ordinary message.

- Capability `private` in `Resume` and `Welcome`, as in ADR 0002 decision 8: the new requests go only to a hub whose `Welcome` listed it.
- Requests: `KeyPublish`, `Keys`, `SendPrivate {session, to, items: [{machine, ct}], ttl_ms, burn}`, `PrivateFetch {id}`, `PrivateAck {id}`. Event kind `msg.private`.
- Tools:
  - `wormhole_send_private(to, body | body_file, ttl_seconds?, burn?)`
  - `wormhole_read_private(id, inline?)`
  - `wormhole_who` marks which sessions can receive private items.
- `wormhole_send` is unchanged.

Errors, all refusing before anything leaves the machine:
- `private messages need a newer hub (no "private" capability)`
- `<login> has no machine that accepts private messages; nothing was sent`
- `the key for <login>@<machine> changed (was ab12…, now cd34…); run "wormhole keys accept" after checking with them`
- `sealed for 2 of 3 machines; <machine> has no key and was skipped` (a reply, not a failure)
- `item 4812 expired or was already read`
- `private body too large (max 4096 bytes)`: the plaintext limit is today's `MAX_BODY` (`proto.rs:7`), checked by the daemon; the hub caps ciphertext bytes and 16 machines per send

## 5. Library

**`crypto_box` 0.9.1** (RustCrypto): NaCl's authenticated public-key box, with a Cure53 audit of version 0.7.1 stated in its README.

- **Nothing in the tree can do this.** `ring` 0.17.14 (Cargo.lock) exposes only `EphemeralPrivateKey` for X25519, so it cannot hold a long-lived decryption key (docs.rs, fetched today).
- **`hpke` 0.15.2** fits better on paper (RFC 9180, associated data), but its README says nobody has done a paid audit, and the release is two days old.
- **`age` 0.12.1** does multi-recipient natively but has no sender authentication; audit status not verified.
- **Bare `x25519-dalek` 3.0.0 + `chacha20poly1305` 0.11.0** means our own construction.

Versions are from crates.io today.

**Settled 2026-11-29 (slice 1 build):**
- **Associated data: not supported.** 0.9.1's `CryptoBox` doc says so, and `crypto_secretbox` 0.1.1's `encrypt_in_place_detached` returns `aead::Error` for non-empty associated data. The header therefore goes inside the sealed plaintext, and the recipient compares it with the hub's envelope. That comparison is required, not optional: a static-key box derives the same key in both directions, so without it the hub could hand A's item to B back to A as if B sent it.
- **Audit: Cure53, 2022, of version 0.7.1**, "with no significant findings" (README of 0.9.1). 0.9.x is not covered. Since 0.7.1 the symmetric layer moved to `crypto_secretbox` 0.1, `x25519-dalek` was replaced by `curve25519-dalek` 4, and `ChaChaBox` changed incompatibly in 0.9.0 to match libsodium.
- **Construction: `SalsaBox`** (X25519 + XSalsa20Poly1305), the original NaCl `crypto_box` and the one the audit and libsodium share. `ChaChaBox` is not used, since it changed incompatibly in 0.9.0.
- **Lock:** `crypto_box` 0.9.1's checksum in `Cargo.lock` equals the sha256 of the crates.io tarball (`16182b4f…f009`). `curve25519-dalek` resolves to 4.1.3, the first release without RUSTSEC-2024-0344. OSV lists no advisory for `crypto_box`, `crypto_secretbox`, `salsa20` or `poly1305`. 0.10.0 is still a pre-release (`0.10.0-pre.0`), so it is not used.

## 6. Slices

P1 to P3 need nothing from ADR 0005 and can ship first for `session:` and `user:`; P4 waits for its slice 2.

1. **Keys.** Key file, `KeyPublish`, `Keys`, pinning, `wormhole keys`. Tests: the key file is 0600 and survives a restart; a key is stored under the whois identity only; a changed key refuses with both fingerprints until accepted.
2. **Send and store.** `SendPrivate`, `private_items`, expiry sweep, fail-closed errors. Tests:
   - after a send, the secret's bytes appear nowhere in the hub database file, the `Log` answer or the activity page;
   - a `msg.private` event reaches only the sender's and recipients' machines (`visible()` defaults to everyone for non-`msg` kinds, `hub/mod.rs:776-778`);
   - sends to an old hub, a keyless user, a misspelt user, `role:` and `all` are each refused;
   - a row is gone after its TTL.
3. **Read.** Notice, `wormhole_read_private`, file-out, `body_file`, burn. Tests: no hook output or channel push contains the plaintext; a second read fails; a tampered ciphertext or mismatched header is rejected; the file is 0600.
4. **Mailbox fit** (after ADR 0005 slice 2). Acknowledgement is the read; redelivery stays within the sealed machines; service tokens cannot fetch. Tests: a dead session's item is readable by another session on the same machine and by none elsewhere.

## 7. Open questions and one-way doors

**For the owner:**
1. Is the metadata row in the team log wanted, or should private traffic be invisible to teammates?
2. Defaults: 24-hour TTL, burn on, file-out on.
3. Is TOFU enough, or must the first key for each machine be accepted by hand?

**One-way doors:**
- the envelope and cipher choice, once items are in flight between auto-updating daemons;
- the per-machine key grain;
- the rule that private recipients are fixed at send, which ADR 0005's mailbox semantics must then carry as an exception.

Reversible: TTLs, tool names, the metadata row.
