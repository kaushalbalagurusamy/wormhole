# Slice spec: private lane v1 (ADR 0006 slices 1 to 3)

Source: `docs/adr/0006-private-lane.md`. Owner requirement (verbatim): "private logs that are encrypted in wire
and at rest for more sensitive work ... Remember these are trusted machines only."

Scope: slice 1 (keys), slice 2 (send and store), slice 3 (read). Slice 4 (mailbox fit) waits for ADR 0005.
Protected test file (the implementer never reads it): `tests/private_lane.rs`.

This is an exact interface contract. Names, wire fields, file names and quoted strings are binding.

## 0. Crypto

- Crate `crypto_box` 0.9.1 (default features), type `crypto_box::SalsaBox` (X25519 + XSalsa20Poly1305, the
  original NaCl `crypto_box`). Keys `crypto_box::SecretKey` / `PublicKey`, generated with
  `SecretKey::generate(&mut crypto_box::aead::OsRng)`; nonces with `SalsaBox::generate_nonce(&mut OsRng)`.
  Never a hand-rolled construction.
- `SalsaBox` refuses associated data (`aead::Error` if non-empty), so the header is sealed inside the plaintext.
- **Sealed plaintext**: the UTF-8 JSON object
  `{"header":{"id":"<id>","from":"<user>@<machine>","to":"<user>@<machine>","expires":<ms>},"body":"<text>"}`.
  - `id`: 32 lowercase hex characters (16 random bytes), made by the sender, the same for every recipient.
  - `from`: the sender's identity as the hub named it in `Welcome` (`user` and `machine`).
  - `to`: the recipient machine's identity.
  - `expires`: absolute expiry, milliseconds since the Unix epoch.
- **Ciphertext on the wire** (`ct`): lowercase hex of `nonce (24 bytes) || SalsaBox::encrypt(nonce, plaintext)`.
  The box is made with `SalsaBox::new(&recipient_public, &sender_secret)` and opened with
  `SalsaBox::new(&sender_public, &recipient_secret)`.
- **Public key text**: 64 lowercase hex characters (the 32 key bytes). **Fingerprint**: the first 16 of them.
  Messages show a fingerprint followed by `…` (U+2026), for example `ab12cd34ef56ab12…`.
- A static-key box derives the same shared key in both directions, so the recipient must check the sealed
  header against the hub's envelope (section 3) or the hub could reflect an item back as if the other side sent it.

## 1. Slice 1: keys

### Daemon files (all in the daemon directory, the socket path's parent, which is already 0700)
- `private-key`: the X25519 secret key as 64 hex characters, mode 0600, created with `O_CREAT|O_EXCL|O_NOFOLLOW`
  on first start and reused on every later start. An existing file that is a symlink, not ours, not mode 0600 or
  not 64 hex characters stops the daemon with an error naming the file.
- `private-pins`: JSON object `{"<user>@<machine>": "<public hex>", ...}`, mode 0600, rewritten atomically
  (write `private-pins.tmp` 0600, then rename). Missing means empty.
- `private/`: directory 0700 for file-outs (slice 3). Every file in it is deleted at daemon start.

### Capability
- `proto::CAP_PRIVATE = "private"`. The hub lists it in `Welcome.caps`; the daemon always lists it in `Resume.caps`.
- The daemon keeps `Link.private` (true while the current connection's `Welcome` listed it; reset on disconnect).
- No private request (`key_publish`, `keys`, `send_private`, `private_fetch`, `private_ack`) is ever sent to a hub
  whose `Welcome` did not list `private`. An old hub drops the connection on an unknown request type.

### Wire (new `Request` variants; serde `type` tag, snake_case)
- `KeyPublish { public: String }` (`"type":"key_publish"`). Sent by the daemon once per connection, right after a
  `Welcome` that lists `private`. The hub validates 64 lowercase hex and upserts
  `private_keys (user, machine, public, first_seen, updated)` under the connection's identity. Extra fields in the
  request (a claimed `user` or `machine`) are ignored. When the key for a `user@machine` changes, the hub deletes that
  machine's undelivered `private_items` rows. Answer `{}`.
- `Keys { to: Target }` (`"type":"keys"`, no session). Answer `{"keys":[{"user","machine","public"}...],
  "skipped":["<machine>", ...]}`:
  - `Target::Session(id)`: the bound owner (`session_owners`) of `id`; its key if it has one, otherwise
    `keys` empty and `skipped` = `[that machine]`. Unknown session: error `no such session`.
  - `Target::User(u)`: every key row of user `u`; `skipped` = machines of `u` in `session_owners` without a key row.
  - `Target::Broadcast`: error `private messages go to session:<id> or user:<login> only`.
- `Snapshot` gains `private_machines: Vec<String>` (`"<user>@<machine>"` with a key row;
  `#[serde(default, skip_serializing_if = "Vec::is_empty")]`).

### Pinning (daemon)
Every key the daemon uses, as sender (recipient keys) or as reader (sender key), is checked against `private-pins`:
- pinned and equal: use it;
- pinned and different: refuse with
  `the key for <user>@<machine> changed (was <old fp>…, now <new fp>…); run "wormhole keys accept <user>@<machine>" after checking with them`;
- not pinned, `first_key = Tofu` (default): pin it, and the send's reply says
  `first private message to <user>@<machine>; key <fp>… pinned`;
- not pinned, `first_key = Manual`: refuse with
  `no accepted key for <user>@<machine> yet (fingerprint <fp>…); run "wormhole keys accept <user>@<machine>" after checking it with them`.

### Socket ops (newline JSON, like `tool`; no session needed)
- `{"op":"keys"}` -> `{"public":"<hex>","fingerprint":"<fp>","pins":{"<user>@<machine>":"<hex>",...}}`.
- `{"op":"keys_accept","who":"<user>@<machine>"}` -> asks the hub `Keys {to: User(user)}`, finds `machine`, pins its
  key (replacing any pin), answers `{"pinned":"<hex>"}`. Errors: hub without `private`
  (`private messages need a newer hub (no "private" capability)`), or `<user>@<machine> has no published key`.

### CLI
- `wormhole keys [--socket S]` prints this machine's fingerprint and full public key, then one line per pin.
- `wormhole keys accept <user>@<machine> [--socket S]` runs `keys_accept` and prints the pinned fingerprint.
- Rotation (`wormhole keys rotate`) and `wormhole hub revoke-key` are deferred (not in this slice).

## 2. Slice 2: send and store

### Wire
- `SendPrivate { session, to: Target, id: String, expires: u64, burn: bool, items: Vec<PrivateItem> }`
  (`"type":"send_private"`), `PrivateItem { machine: String, ct: String }`. The ADR's `ttl_ms` is replaced by the
  absolute `expires` so the sealed header and the hub's envelope carry the same number regardless of clock skew.
- Hub checks, each refusing the whole send with an error and storing nothing:
  - the session is the caller's (`own`); `to` is not `Broadcast`
    (`private messages go to session:<id> or user:<login> only`);
  - `id` is 32 lowercase hex; `expires` is after now and at most now + 7 days + 5 minutes
    (`expiry must be within 7 days`);
  - 1 to 16 items (`a private send needs 1 to 16 machines`), distinct machines, each `ct` lowercase hex of at most
    `MAX_PRIVATE_CT = 2 * (6 * MAX_BODY + 1024)` (a body JSON-escapes to at most six bytes per byte) characters (`private ciphertext too large`);
  - every item's machine has a key row for the recipient user (the session's bound owner user, or `u`); for
    `Session`, exactly one item, for the bound machine (`items must be sealed for the recipient's machines`).
- Store: one `private_items` row per item: `(seq, id, ts, from_session, from_user, from_machine, from_public,
  to_target, to_user, to_machine, expires, burn, ct)`, primary key `(seq, to_machine)`. `from_public` is the hub's key
  row for the sender at send time (no row: error `publish a key first`). The database runs
  `PRAGMA secure_delete = ON`.
- Event kind `msg.private`, data
  `{"id","to":<Target>,"to_user","to_machines":[...],"bytes":<total ct chars>,"expires","burn"}`, never `ct`.
  Answer `{"seq": <event seq>}`. The `events` row therefore never holds ciphertext.
- `visible()`: a `msg.private` event goes only to the sender's machine and to `to_user` on each of `to_machines`.
- Team log: when the hub's `private_log_row` is on (default) and the sender's daemon advertised the team log, one
  row of kind `private`, empty text, `to` as for `msg`, data = the event data (no `ct`). Off: no row. The `Log`
  kind filter accepts `private`.
- Activity page: a `msg.private` event shows `to`, `bytes` and `expires` only.
- Sweep: `sweep_once(t)` deletes `private_items` with `expires <= t`.

### Tool `send_private` (socket `tool` op, MCP `wormhole_send_private`)
Arguments: `to` (`session:<id>` or `user:<login>`), exactly one of `body` or `body_file` (path of a file holding the
text), optional `ttl_seconds`, optional `burn`. Checks, in order, all before anything is sent:
1. hub has `private`, else `private messages need a newer hub (no "private" capability)`;
2. `to`: `role:...` or `all` -> `private messages go to session:<id> or user:<login> only; role: and all are refused`;
   anything else not `session:`/`user:` -> the same error;
3. body: both or neither -> `give body or body_file, not both`; `body_file` unreadable -> `cannot read body_file: ...`;
   empty after trim -> `empty message`; more than `MAX_BODY` bytes -> `private body too large (max 4096 bytes)`.
   `body_file` is confined to the session's repository:
   - no session repository -> `body_file needs a session in a git repository`;
   - an absolute path or any `..` component -> `body_file must be a path relative to the repository`;
   - joined to the repository root and canonicalized (symlinks resolved), it must stay under the canonical root,
     else `body_file is outside the repository`;
   - an empty path, or one that normalizes to empty or `.` -> `body_file must name a file in the repository`;
   - anything under the canonical daemon directory (key, pins, hook token), matching the daemon's `protected`
     globs, or matching the delegation deny paths (`delegation::DEFAULT_DENY_PATHS` always, lowercase normalised
     glob match, plus a configured policy's `denied_path`; a policy can only add denials, so a disabled or narrowed
     denylist never drops the defaults) -> `body_file is a protected file`;
   - a configured delegation policy that fails to load refuses the send:
     `body_file refused: delegation policy: <load error>` (never a fallback to the defaults);
   - only a regular file (checked before opening, then opened `O_NOFOLLOW|O_NONBLOCK` and checked again), else
     `body_file is not a regular file`; a file with more than one hard link is refused
     (`body_file has more than one link; refused`), since no path check can confine a hard link; the length is checked from the metadata and the read is capped at
     `MAX_BODY + 1` bytes;
   - after the open, the file's real path is taken from the descriptor (`F_GETPATH` on macOS,
     `/proc/self/fd/N` on Linux) and its `(st_dev, st_ino)` compared with a fresh stat of that path, else
     `body_file changed while it was read`; that real path must pass the repository, daemon-directory and
     protected checks again, with the same errors;
4. `ttl_seconds` above 604800 -> `ttl_seconds must be at most 604800 (7 days)`; 0 or absent -> config default;
5. `Keys {to}`; no keys -> `user:` target: `<login> has no machine that accepts private messages; nothing was sent`;
   `session:` target: `session <id> is on a machine that does not accept private messages; nothing was sent`;
6. pin check for every recipient key (section 1); any refusal refuses the whole send.
Then seal once per machine and send `SendPrivate`. Reply (never the body):
`sent privately (item <seq>) to <n> machine(s): <user>@<m1>, ...; expires <HH:MM:SS UTC>` followed by, one per line,
any first-contact pin notes and, for each skipped machine, `<machine> has no key and was skipped`. When some were
skipped the first line is instead `sent privately (item <seq>), sealed for <n> of <n+k> machines: ...`.

## 3. Slice 3: read

### Notice (daemon `State::apply`, kind `msg.private`)
Raised only when this machine is a recipient (`to_user` is this daemon's user and `to_machines` contains its
machine); for `Session` targets only that session, for `User` targets every local session. Never for the sender's
own sessions unless they are recipients. Tag `wormhole-private`, notice kind `private`, counted as a message
(`msg = true`). Text exactly:
`Private item <seq> from <user>@<machine> (session <from_session>), <bytes> bytes, expires <HH:MM:SS UTC>. Read it with wormhole_read_private.`
No hook output, channel push or inbox ever carries the plaintext.

### Wire
- `PrivateFetch { session, seq }` (`"type":"private_fetch"`): the row for `(seq, caller machine)` where the
  caller's user is `to_user` and `expires > now`, else `item <seq> expired or was already read`. Answer
  `{"seq","id","from_session","from_user","from_machine","from_public","to_user","to_machine","expires","burn","ct"}`.
- `PrivateAck { session, seq }` (`"type":"private_ack"`): if the caller's row exists and `burn`, delete it. Rows of
  other machines are untouched. Answer `{}`.

### Tool `read_private` (MCP `wormhole_read_private`)
Arguments: `id` (the item seq, integer), optional `inline` (bool). Steps:
1. hub has `private` (same error as send);
2. `PrivateFetch`;
3. open the box; failure -> `item <seq> could not be opened: it was altered or not sealed for this machine`;
4. parse the plaintext and compare its header with the envelope: `id`, `from` = `from_user@from_machine`,
   `to` = this daemon's identity, `expires`. Any difference ->
   `item <seq>'s sealed header does not match the hub's envelope; refused`;
5. pin check of `from_public` for `from_user@from_machine` (section 1), only now, so a key whose item does
   not open and match is never pinned;
6. output:
   - `inline=true`, or the config's `file_out = false`: reply
     `Private item <seq> from <user>@<machine>:\n<body>`;
   - otherwise write `private/<seq>-<expires>.txt` (mode 0600, `O_EXCL|O_NOFOLLOW`) holding exactly the body, and
     reply `Private item <seq> from <user>@<machine> saved to <absolute path> (mode 600; deleted at <HH:MM:SS UTC>). Read the file only if you need the value.`;
7. `PrivateAck` (after the file is written, so burn cannot lose it).
A daemon task deletes file-outs whose `<expires>` has passed (checked at least every 60 s), and all of them at start.

### Hooks
`PreToolUse` and `PostToolUse` inputs whose `tool_name` ends in `wormhole_send_private` or `wormhole_read_private`
are answered with the normal output (inbox delivery) and their `tool_input`/`tool_response` are not read or kept.

## 4. Configuration (owner decisions D7, defaults = the ADR's recommendation)

| Setting | Where | Default | CLI |
|---|---|---|---|
| First-key acceptance | `DaemonConfig.private.first_key` (`FirstKey::Tofu` / `FirstKey::Manual`) | `Tofu` | `wormhole daemon --private-first-key tofu\|manual` |
| Default expiry | `DaemonConfig.private.ttl` (`Duration`) | 24 h | `--private-ttl-secs 86400` |
| Delete on read | `DaemonConfig.private.burn` | `true` | `--private-keep-after-read` sets false |
| File-out on read | `DaemonConfig.private.file_out` | `true` | `--private-inline` sets false |
| Team log metadata row | `HubConfig.private_log_row` | `true` | `wormhole hub --no-private-log-row` sets false |

`daemon::PrivateConfig` is `pub`, implements `Default` with the values above, and is a field `private` of
`DaemonConfig` set by `DaemonConfig::new`.

## 5. MCP tools
- `wormhole_send_private(to, body | body_file, ttl_seconds?, burn?)` -> daemon tool `send_private`.
- `wormhole_read_private(id, inline?)` -> daemon tool `read_private`.
- `wormhole_who`: sessions whose machine is in `Snapshot.private_machines` get ` (private)` after `user@machine`.
- `wormhole_send` is unchanged.

## 6. Acceptance tests (in `tests/private_lane.rs`)
Slice 1: key file 0600, 64 hex, same key after restart; key stored under the connection identity only (claimed
fields ignored); changed key refuses with both fingerprints until `keys_accept`; manual mode refuses first contact
until accepted. Slice 2: secret absent from the hub's database, WAL and SHM files, the `Log` answer and
`/api/state`, while the ciphertext row exists; `msg.private` reaches only the sender and recipient machines, live
and on replay; refusals for an old hub (no private frame ever sent), a keyless user, a misspelt user, `role:` and
`all`; a row is gone after its expiry; a non-recipient machine cannot fetch or ack; metadata row on and off.
Slice 3: notice and push never contain the plaintext; second read fails with burn and works without; altered
ciphertext and a mismatched or reflected header are refused; the file-out is 0600 and holds the body; `inline`
returns the body; `body_file` sends a file's content.
