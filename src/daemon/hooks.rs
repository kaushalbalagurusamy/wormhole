//! Claude Code hook handling, shared by the HTTP endpoint and the `wormhole hook` command.
//! Hooks fail open: if the hub does not answer by the deadline the action goes ahead with a
//! note that state is stale. `PreToolUse` returns `permissionDecision: "allow"` only under an
//! open bypass contract the receiving owner granted (`deleg::bypass`), never otherwise.

use super::{Daemon, HubError};
use crate::proto::*;
use crate::{glob, repo, text};
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

pub const STALE_HUB: &str = "[wormhole] Coordination state is stale: the wormhole hub did not answer, so leases were not checked and other sessions' recent activity may be missing. The action was not blocked.";
pub const STALE_DAEMON: &str = "[wormhole] Coordination state is stale: the local wormhole daemon did not answer, so other sessions' work and leases are unknown. The action was not blocked.";

const OUTSIDE: &str =
    "[wormhole] This edit is outside the session's repository and was not lease-checked.";

pub(super) const EDIT_TOOLS: &[&str] = &["Edit", "Write", "MultiEdit", "NotebookEdit"];

pub(crate) async fn serve_http(d: Arc<Daemon>, l: tokio::net::TcpListener) {
    let app = axum::Router::new()
        .route("/hook", axum::routing::post(http_hook))
        .with_state(d);
    let _ = axum::serve(l, app).await;
}

/// Only Claude Code on this machine should reach this endpoint. Reject anything that looks
/// like a browser (an Origin header) or a DNS-rebound request (a Host that is not loopback).
fn local_request(headers: &HeaderMap, port: u16) -> bool {
    if headers.contains_key(header::ORIGIN) {
        return false;
    }
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
    ]
    .iter()
    .any(|h| h == host)
}

/// Constant-time comparison of the Authorization header with the daemon's hook token, so
/// other local users (who can reach loopback) cannot drive this user's daemon.
fn authorized(headers: &HeaderMap, token: &str) -> bool {
    let got = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .unwrap_or("");
    let (a, b) = (got.as_bytes(), token.as_bytes());
    a.len() == b.len()
        && !b.is_empty()
        && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Most bytes read from one hook body. Bodies carry file contents and are reduced while
/// they stream in (see `shrink`), so this only bounds time spent, not memory.
const MAX_HOOK_STREAM: u64 = 1024 * 1024 * 1024;

fn refusal(reason: &str) -> Value {
    json!({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": format!("[wormhole] {reason} The tool call was refused so a protected path cannot be bypassed; retry with a smaller change."),
    }})
}

fn refuse(reason: &str) -> Response {
    Json(refusal(reason)).into_response()
}

/// Headers and token are checked before any of the body is read. No body size gets a 413:
/// Claude Code would treat that as a non-blocking error and the edit would skip the check.
async fn http_hook(State(d): State<Arc<Daemon>>, req: axum::extract::Request) -> Response {
    use futures_util::StreamExt;
    let headers = req.headers();
    if !local_request(headers, d.cfg_port()) || !authorized(headers, &d.hook_token) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let json_body = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        });
    if !json_body {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let mut stream = req.into_body().into_data_stream();
    let mut sh = super::shrink::Shrinker::default();
    let mut total: u64 = 0;
    while let Some(chunk) = stream.next().await {
        let Ok(chunk) = chunk else {
            return refuse("The hook request could not be read in full.");
        };
        total += chunk.len() as u64;
        if total > MAX_HOOK_STREAM {
            return refuse("The hook request was too large to check.");
        }
        sh.feed(&chunk);
    }
    let Some(reduced) = sh.finish() else {
        return refuse("The hook request was too large to check.");
    };
    let Ok(input) = serde_json::from_slice::<Value>(&reduced) else {
        return refuse("The hook request could not be read as JSON.");
    };
    Json(handle(&d, input).await).into_response()
}

impl Daemon {
    fn cfg_port(&self) -> u16 {
        self.http_port.load(std::sync::atomic::Ordering::SeqCst) as u16
    }
}

fn output(event: &str, context: &str) -> Value {
    if context.is_empty() {
        return json!({});
    }
    json!({"hookSpecificOutput": {"hookEventName": event, "additionalContext": context}})
}

fn join(parts: &[&str]) -> String {
    parts
        .iter()
        .filter(|p| !p.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Handle one hook input. Always returns a valid hook output. Tool calls in flight and the
/// time of the last hook are noted for the updater, which swaps the binary only when idle.
pub(crate) async fn handle(d: &Daemon, input: Value) -> Value {
    let note = input["session_id"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= MAX_FIELD)
        .map(|s| {
            (
                s.to_string(),
                input["hook_event_name"].as_str().unwrap_or("").to_string(),
                input["tool_use_id"]
                    .as_str()
                    .unwrap_or("")
                    .chars()
                    .take(256)
                    .collect::<String>(),
            )
        });
    {
        let mut idle = d.idle.lock().unwrap();
        idle.touch();
        if let Some((s, e, id)) = &note {
            if e == "PreToolUse" {
                idle.tool_started(s, id);
            }
        }
    }
    let out = handle_event(d, input).await;
    let mut idle = d.idle.lock().unwrap();
    idle.touch();
    if let Some((s, e, id)) = &note {
        match e.as_str() {
            "PostToolUse" => idle.tool_finished(s, id),
            "SessionEnd" => idle.session_ended(s),
            _ => {}
        }
    }
    out
}

async fn handle_event(d: &Daemon, input: Value) -> Value {
    let deadline = Instant::now() + d.cfg.hub_deadline;
    let event = input["hook_event_name"].as_str().unwrap_or("").to_string();
    let Some(session) = input["session_id"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= MAX_FIELD)
    else {
        return json!({});
    };
    let cwd = input["cwd"].as_str().map(PathBuf::from);
    let hub_ok = ensure_session(d, session, cwd.as_deref(), deadline).await;
    match event.as_str() {
        "SessionStart" => {
            let state = if hub_ok {
                who_text(d, session, deadline).await.ok()
            } else {
                None
            };
            let inbox = take_inbox(d, session);
            let ctx = match state {
                Some(s) => join(&[&s, &inbox]),
                None => join(&[STALE_HUB, &inbox]),
            };
            output("SessionStart", &ctx)
        }
        "PreToolUse" => pre_tool_use(d, session, &input, hub_ok, deadline).await,
        "PostToolUse" => {
            let recorded = record_activity(d, session, &input, hub_ok, deadline).await;
            let shell = super::shell::post(d, session, &input, hub_ok, deadline).await;
            let stale = if hub_ok && recorded { "" } else { STALE_HUB };
            output(
                "PostToolUse",
                &join(&[stale, &shell, &take_inbox(d, session)]),
            )
        }
        "UserPromptSubmit" => {
            let stale = if hub_ok { "" } else { STALE_HUB };
            output("UserPromptSubmit", &join(&[stale, &take_inbox(d, session)]))
        }
        "SessionEnd" => {
            let _ = d
                .request(
                    Request::Bye {
                        session: session.into(),
                    },
                    deadline,
                )
                .await;
            d.st.lock().unwrap().sessions.remove(session);
            json!({})
        }
        _ => json!({}),
    }
}

/// Note the session locally and make sure the hub knows it. False if the hub is unavailable.
async fn ensure_session(d: &Daemon, session: &str, cwd: Option<&Path>, deadline: Instant) -> bool {
    let found = cwd.and_then(repo::find);
    // Resolved outside the lock: it may run git.
    let cur =
        d.st.lock()
            .unwrap()
            .sessions
            .get(session)
            .and_then(|s| s.repo.clone());
    let found = cwd.and_then(|c| pinned(cur.as_ref(), c, found));
    {
        let mut st = d.st.lock().unwrap();
        let s = st.sess(session);
        s.touch();
        if let Some(c) = cwd {
            if s.cwd.as_deref() != Some(c) || s.repo != found {
                s.cwd = Some(c.to_path_buf());
                if s.repo != found {
                    s.repo = found;
                    s.hello_gen = 0;
                }
            }
        }
    }
    !matches!(d.hello(session, deadline).await, Err(HubError::Unavailable))
}

/// The session's repository for a hook from `cwd`. Once known, its root and id stay fixed
/// while the cwd is in no repository or under that root: git config or a `.git` written
/// beneath the root must not re-root the session or change its id. Only the branch is
/// re-read. The one move inside the root is into a submodule the root's committed
/// `.gitmodules` registers (see `repo::registered_submodule`). A cwd outside the root moves
/// the session as before.
fn pinned(
    cur: Option<&repo::RepoInfo>,
    cwd: &Path,
    found: Option<repo::RepoInfo>,
) -> Option<repo::RepoInfo> {
    let Some(r) = cur else {
        return found;
    };
    let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let inside = cwd.starts_with(&r.root) || canon(cwd).starts_with(canon(&r.root));
    if let Some(f) = found {
        if !inside {
            return Some(f);
        }
        if f.root != r.root {
            if let Some(id) = repo::registered_submodule(&r.root, &r.id, &f.root) {
                return Some(repo::RepoInfo { id, ..f });
            }
        }
    }
    let branch = repo::find(&r.root)
        .filter(|f| f.root == r.root)
        .map_or_else(|| r.branch.clone(), |f| f.branch);
    Some(repo::RepoInfo {
        branch,
        ..r.clone()
    })
}

/// Deliver queued notices that fit, leaving the rest for next time.
pub(crate) fn take_inbox(d: &Daemon, session: &str) -> String {
    let (text, read) = {
        let mut st = d.st.lock().unwrap();
        let s = st.sess(session);
        let mut blocks: Vec<String> = Vec::new();
        if s.dropped > 0 {
            blocks.push(format!(
                "[wormhole] {} older notices were dropped because the inbox was full.",
                s.dropped
            ));
        }
        blocks.extend(s.inbox.iter().map(|n| n.block.clone()));
        let (text, n) = text::assemble(&blocks);
        let n_notices = if s.dropped > 0 {
            n.saturating_sub(1)
        } else {
            n
        };
        if n > 0 {
            s.dropped = 0;
        }
        let read: Vec<u64> = s
            .inbox
            .drain(..n_notices)
            .filter_map(|n| n.msg_seq)
            .collect();
        (text, read)
    };
    // Fire-and-forget read receipts; the hub's reply (to id u64::MAX) is ignored.
    let delivered = !read.is_empty();
    for seq in read {
        d.send_up(Up::Req {
            id: u64::MAX,
            req: Request::MsgRead {
                session: session.into(),
                seq,
            },
        });
    }
    // Delivered messages no longer hold the hub cursor back.
    if delivered {
        let ack = d.st.lock().unwrap().ack_due();
        if let Some(seq) = ack {
            d.send_up(Up::Ack { seq });
        }
    }
    text
}

/// Repo id, the canonical root the path is relative to, and the path, for an edit-like tool
/// input, resolved through symlinks and `..`. The path is relative to the file's own
/// worktree when that worktree belongs to the session's repository (a sibling or nested
/// linked worktree), else to the session's root; `None` when the file is outside both.
pub(super) fn tool_path(
    d: &Daemon,
    session: &str,
    input: &Value,
) -> Option<(String, PathBuf, String)> {
    let ti = &input["tool_input"];
    let file = ti["file_path"]
        .as_str()
        .or_else(|| ti["notebook_path"].as_str())?;
    let (r, cwd) = {
        let st = d.st.lock().unwrap();
        let s = st.sessions.get(session)?;
        (s.repo.clone()?, s.cwd.clone()?)
    };
    let (root, rel) = resolve(&r, &cwd, file)?;
    // Cleaned once here so the lease check, the protection check and the reported activity
    // all use the same path. One over MAX_FIELD comes back uncleaned (cleaning would cut it
    // to a different, shorter path) for the caller to refuse.
    Some((
        r.id,
        root,
        if rel.len() <= MAX_FIELD {
            text::plain(&rel, MAX_FIELD)
        } else {
            rel
        },
    ))
}

fn resolve(r: &repo::RepoInfo, cwd: &Path, file: &str) -> Option<(PathBuf, String)> {
    let mut cur = cwd.join(file);
    let near = loop {
        if let Ok(c) = std::fs::canonicalize(&cur) {
            break c;
        }
        cur = cur.parent()?.to_path_buf();
    };
    let dir = if near.is_dir() {
        Some(near.as_path())
    } else {
        near.parent()
    };
    let root = std::fs::canonicalize(&r.root).ok()?;
    // Only the session's own checkout or a worktree its repository registered: a planted
    // `.git` with a copied config must not move a path out from under a protected glob.
    if let Some(f) = dir.and_then(repo::find).filter(|f| {
        f.id == r.id && (f.root == root || repo::registered_worktree_of(&f.root, &root))
    }) {
        if let Some(rel) = repo::canonical_relative(&f.root, cwd, file) {
            return Some((f.root, rel));
        }
    }
    let rel = repo::canonical_relative(&root, cwd, file)?;
    Some((root, rel))
}

/// Protected-glob match against the session's root; case-insensitive where its filesystem is.
pub(super) fn is_protected(d: &Daemon, session: &str, rel: &str) -> bool {
    let root =
        d.st.lock()
            .unwrap()
            .sessions
            .get(session)
            .and_then(|s| s.repo.as_ref().map(|r| r.root.clone()));
    match root {
        Some(root) => is_protected_at(d, &root, rel),
        None => d.cfg.protected.iter().any(|g| glob::matches(g, rel)),
    }
}

/// Protected-glob match for a path relative to `root`; case-insensitive where its filesystem is.
pub(super) fn is_protected_at(d: &Daemon, root: &Path, rel: &str) -> bool {
    let ci = repo::case_insensitive(root);
    d.cfg.protected.iter().any(|g| {
        glob::matches(g, rel) || (ci && glob::matches(&g.to_lowercase(), &rel.to_lowercase()))
    })
}

fn ago(ms: u64) -> String {
    let s = now_ms().saturating_sub(ms) / 1000;
    if s < 120 {
        format!("{s} s")
    } else {
        format!("{} min", s / 60)
    }
}

fn held_text(l: &LeaseInfo, rel: &str, repo: &str, protected: bool, lost: Option<u64>) -> String {
    let a = text::attr;
    let mut t = format!(
        "WARNING from wormhole: {rel} in {} is leased by another session: {} ({}@{}), scope {}, since {} ({} ago), expiring in {} s.",
        a(repo),
        a(&l.session),
        a(&l.user),
        a(&l.machine),
        a(&l.scope),
        super::state::hms(l.since),
        ago(l.since),
        l.expires.saturating_sub(now_ms()) / 1000
    );
    if let Some(tok) = lost {
        t.push_str(&format!(
            " This session's earlier lease on it (token {tok}) is no longer valid."
        ));
    }
    if protected {
        t.push_str(" The path is protected, so the edit was refused. Ask the holder with wormhole_request_transfer or message them with wormhole_send.");
    } else {
        t.push_str(" Editing it now may conflict with their work; consider messaging them (wormhole_send) or asking for the lease (wormhole_request_transfer) first.");
    }
    t
}

/// The lease check and its warnings, then, only under an open bypass contract the receiving
/// owner granted, an `allow` (see `deleg::bypass`). Without one the output is the check's.
async fn pre_tool_use(
    d: &Daemon,
    session: &str,
    input: &Value,
    hub_ok: bool,
    deadline: Instant,
) -> Value {
    super::shell::pre(d, session, input, deadline).await;
    let (out, granted) = lease_check(d, session, input, hub_ok, deadline).await;
    super::deleg::bypass(d, session, input, out, granted, hub_ok).await
}

/// The output and whether the lease step ended with the path held by this session.
async fn lease_check(
    d: &Daemon,
    session: &str,
    input: &Value,
    hub_ok: bool,
    deadline: Instant,
) -> (Value, bool) {
    let tool = input["tool_name"].as_str().unwrap_or("");
    if !EDIT_TOOLS.contains(&tool) {
        return (json!({}), false);
    }
    // The repository comes from the session's cwd only; outside one no path is ever checked.
    let in_repo =
        d.st.lock()
            .unwrap()
            .sessions
            .get(session)
            .is_some_and(|s| s.repo.is_some());
    if !in_repo {
        return (json!({}), false);
    }
    if in_git_dir(d, session, input) {
        return (
            json!({"hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": GIT_DIR,
            }}),
            false,
        );
    }
    let ti = &input["tool_input"];
    // A path over 4 KiB reaches here blanked by `shrink`.
    let blank = ti["file_path"]
        .as_str()
        .or_else(|| ti["notebook_path"].as_str())
        == Some("");
    // A blank path would resolve to the cwd, which is not the file being edited.
    let path = if blank {
        None
    } else {
        tool_path(d, session, input)
    };
    if path.is_none() && !blank {
        let written = ti["file_path"]
            .as_str()
            .or_else(|| ti["notebook_path"].as_str())
            .map(Path::new);
        let outside = written.is_some_and(|p| {
            p.is_absolute()
                || p.components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
        });
        return (
            if outside {
                output("PreToolUse", OUTSIDE)
            } else {
                json!({})
            },
            false,
        );
    }
    if !hub_ok {
        return (output("PreToolUse", STALE_HUB), false);
    }
    // Either spelling too long to check refuses the edit: a `.git` beneath the root must not
    // shorten a path out of this refusal.
    let alt = root_spelling(d, session, input);
    let fits = !alt.as_ref().is_some_and(|(_, a)| a.len() > MAX_FIELD);
    let Some((repo_id, root, rel)) = path.filter(|(_, _, rel)| fits && rel.len() <= MAX_FIELD)
    else {
        // Deny only if the hub answers now: `hub_ok` can be a cached registration.
        let beat = Request::Heartbeat {
            session: session.into(),
        };
        return (
            match d.request(beat, deadline).await {
                Err(HubError::Unavailable) => output("PreToolUse", STALE_HUB),
                _ => refusal("The file path was too long to check."),
            },
            false,
        );
    };
    let key = (repo_id.clone(), rel.clone());
    let had = d.st.lock().unwrap().sess(session).tokens.contains_key(&key);
    let first = scope_check(d, session, &repo_id, &root, &rel, deadline).await;
    // The session-root spelling is always checked too: a `.git` beneath the root (real or
    // planted, they look the same on disk) may add the worktree-relative check, never
    // replace this one.
    let Some((sroot, alt)) = alt.filter(|(r, a)| *r != root || *a != rel) else {
        return first;
    };
    let denied = |v: &Value| decision_of(v) == Some("deny");
    if denied(&first.0) {
        return first;
    }
    let second = scope_check(d, session, &repo_id, &sroot, &alt, deadline).await;
    if denied(&second.0) {
        // A refused edit keeps no lease this call took under the other spelling.
        if !had {
            let token = d.st.lock().unwrap().sess(session).tokens.remove(&key);
            if let Some(token) = token {
                let release = Request::LeaseRelease {
                    session: session.into(),
                    repo: key.0,
                    scope: key.1,
                    token,
                };
                let _ = d.request(release, deadline).await;
            }
        }
        return second;
    }
    let ctx = join(&[context_of(&first.0), context_of(&second.0)]);
    (output("PreToolUse", &ctx), first.1 && second.1)
}

fn decision_of(v: &Value) -> Option<&str> {
    v["hookSpecificOutput"]["permissionDecision"].as_str()
}

fn context_of(v: &Value) -> &str {
    v["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap_or("")
}

const GIT_DIR: &str = "[wormhole] Edits inside a .git directory, or to a .git file, are refused: git's own files decide which repository and worktree a path belongs to. Ask the user to make this change.";

/// Does the edited path, as written or with its existing part resolved through symlinks,
/// have a `.git` component (in any case)?
fn in_git_dir(d: &Daemon, session: &str, input: &Value) -> bool {
    let ti = &input["tool_input"];
    let Some(file) = ti["file_path"]
        .as_str()
        .or_else(|| ti["notebook_path"].as_str())
        .filter(|f| !f.is_empty())
    else {
        return false;
    };
    let Some(cwd) =
        d.st.lock()
            .unwrap()
            .sessions
            .get(session)
            .and_then(|s| s.cwd.clone())
    else {
        return false;
    };
    let git = |p: &Path| {
        p.components()
            .any(|c| c.as_os_str().eq_ignore_ascii_case(".git"))
    };
    let full = cwd.join(file);
    let mut cur = full.as_path();
    let near = loop {
        if let Ok(c) = std::fs::canonicalize(cur) {
            break Some(c);
        }
        match cur.parent() {
            Some(p) => cur = p,
            None => break None,
        }
    };
    git(&full) || near.is_some_and(|c| git(&c))
}

/// The edited file relative to the session's own (canonical) root, when it lies under it.
fn root_spelling(d: &Daemon, session: &str, input: &Value) -> Option<(PathBuf, String)> {
    let ti = &input["tool_input"];
    let file = ti["file_path"]
        .as_str()
        .or_else(|| ti["notebook_path"].as_str())?;
    let (root, cwd) = {
        let st = d.st.lock().unwrap();
        let s = st.sessions.get(session)?;
        (s.repo.as_ref()?.root.clone(), s.cwd.clone()?)
    };
    let root = std::fs::canonicalize(root).ok()?;
    let rel = repo::canonical_relative(&root, &cwd, file)?;
    // One over MAX_FIELD comes back uncleaned, for the caller to refuse.
    let rel = if rel.len() <= MAX_FIELD {
        text::plain(&rel, MAX_FIELD)
    } else {
        rel
    };
    Some((root, rel))
}

/// Renew or acquire the lease on one scope, with the holder warning or protected deny.
async fn scope_check(
    d: &Daemon,
    session: &str,
    repo_id: &str,
    root: &Path,
    rel: &str,
    deadline: Instant,
) -> (Value, bool) {
    let (repo_id, rel) = (repo_id.to_string(), rel.to_string());
    let protected = is_protected_at(d, root, &rel);
    let ttl_ms = d.cfg.lease_ttl.as_millis() as u64;
    let key = (repo_id.clone(), rel.clone());
    let token = d.st.lock().unwrap().sess(session).tokens.get(&key).copied();
    let mut lost = None;
    if let Some(token) = token {
        let renew = Request::LeaseRenew {
            session: session.into(),
            repo: repo_id.clone(),
            scope: rel.clone(),
            token,
            ttl_ms,
        };
        match d.request(renew, deadline).await {
            Ok(_) => return (json!({}), true),
            Err(HubError::Unavailable) => return (output("PreToolUse", STALE_HUB), false),
            Err(HubError::Rejected(_)) => {
                d.st.lock().unwrap().sess(session).tokens.remove(&key);
                lost = Some(token);
            }
        }
    }
    let acquire = Request::LeaseAcquire {
        session: session.into(),
        repo: repo_id.clone(),
        scope: rel.clone(),
        ttl_ms,
    };
    match d.request(acquire, deadline).await {
        Err(HubError::Unavailable) => (output("PreToolUse", STALE_HUB), false),
        Err(HubError::Rejected(e)) => {
            let t = format!("[wormhole] Lease check failed: {}", text::one_line(&e, 200));
            // A protected path that could not be checked is refused, not waved through.
            let out = if protected {
                json!({"hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": format!("{t} The path is protected, so the edit was refused."),
                }})
            } else {
                output("PreToolUse", &t)
            };
            (out, false)
        }
        Ok(v) => match serde_json::from_value::<LeaseResult>(v) {
            Ok(LeaseResult::Granted { lease }) => {
                d.st.lock()
                    .unwrap()
                    .sess(session)
                    .tokens
                    .insert(key, lease.token);
                let out = match lost {
                    // Fencing: the old token was rejected; say so even though the path was free.
                    Some(old) => output(
                        "PreToolUse",
                        &format!(
                            "[wormhole] This session's lease on {rel} (token {old}) lapsed and was granted again (token {}). Another session may have edited the file in between; re-read it if that matters.",
                            lease.token
                        ),
                    ),
                    None => json!({}),
                };
                (out, true)
            }
            Ok(LeaseResult::Held { lease }) => {
                let t = held_text(&lease, &rel, &repo_id, protected, lost);
                let out = if protected {
                    json!({"hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": t,
                    }})
                } else {
                    output("PreToolUse", &t)
                };
                (out, false)
            }
            Err(_) => (json!({}), false),
        },
    }
}

/// Record what the tool did: edits as activity, reads for change notices, git commit and
/// push by name only. Never sends file contents, command text or tool output. False if
/// the hub was needed and did not answer.
async fn record_activity(
    d: &Daemon,
    session: &str,
    input: &Value,
    hub_ok: bool,
    deadline: Instant,
) -> bool {
    let tool = input["tool_name"].as_str().unwrap_or("");
    let path = tool_path(d, session, input).filter(|(_, _, rel)| rel.len() <= MAX_FIELD);
    let last = d.st.lock().unwrap().last_seq.unwrap_or(0);
    if tool == "Read" {
        if let Some((id, _, rel)) = path {
            d.st.lock()
                .unwrap()
                .sess(session)
                .reads
                .insert((id, rel), last);
        }
        return true;
    }
    let (kind, repo_id, paths, summary) = if EDIT_TOOLS.contains(&tool) {
        let Some((repo_id, root, rel)) = path else {
            return true;
        };
        super::shell::note_edit(d, session, &root, &rel);
        // Your own edit counts as having read the result.
        d.st.lock()
            .unwrap()
            .sess(session)
            .reads
            .insert((repo_id.clone(), rel.clone()), last);
        ("edit", repo_id, vec![rel.clone()], format!("edited {rel}"))
    } else if tool == "Bash" {
        let cmd = input["tool_input"]["command"]
            .as_str()
            .unwrap_or("")
            .trim_start();
        let kind = if cmd.starts_with("git commit") {
            "commit"
        } else if cmd.starts_with("git push") {
            "push"
        } else {
            return true;
        };
        let st = d.st.lock().unwrap();
        let Some(r) = st.sessions.get(session).and_then(|s| s.repo.clone()) else {
            return true;
        };
        (kind, r.id, vec![], format!("git {kind}"))
    } else {
        return true;
    };
    if !hub_ok {
        return false;
    }
    let req = Request::Activity {
        session: session.into(),
        kind: kind.into(),
        repo: repo_id,
        paths,
        summary,
    };
    !matches!(d.request(req, deadline).await, Err(HubError::Unavailable))
}

/// "Who is working on what", for SessionStart and the wormhole_who tool.
pub(crate) async fn who_text(
    d: &Daemon,
    session: &str,
    deadline: Instant,
) -> Result<String, HubError> {
    let v = d.request(Request::Snapshot, deadline).await?;
    let snap: Snapshot = serde_json::from_value(v).unwrap_or_default();
    let my_repo =
        d.st.lock()
            .unwrap()
            .sessions
            .get(session)
            .and_then(|s| s.repo.as_ref().map(|r| r.id.clone()));
    // The block is cut at text::MAX_BLOCK characters, so this repository's leases go first,
    // then its sessions, then a count of the rest; lines that do not fit are counted.
    const ROOM: usize = text::MAX_BLOCK - 300;
    let mut body = String::new();
    let lines = |header: &str, items: Vec<String>, body: &mut String| {
        if items.is_empty() {
            return;
        }
        body.push_str(header);
        let total = items.len();
        for (i, l) in items.into_iter().enumerate() {
            if body.chars().count() + l.chars().count() > ROOM {
                body.push_str(&format!("- and {} more\n", total - i));
                return;
            }
            body.push_str(&l);
        }
    };
    let here = |repo: &str| my_repo.as_deref().is_none_or(|r| r == repo);
    // Names come from the hub as stored; folded to one line so none can start a forged line.
    let one = |s: &str| text::plain(s, MAX_FIELD);
    let leases: Vec<String> = snap
        .leases
        .iter()
        .filter(|l| here(&l.repo))
        .map(|l| {
            format!(
                "- {} held by session {} ({}@{}) since {}\n",
                one(&l.scope),
                one(&l.session),
                one(&l.user),
                one(&l.machine),
                super::state::hms(l.since)
            )
        })
        .collect();
    lines("Leases in this repository:\n", leases, &mut body);
    let others: Vec<&SessionInfo> = snap
        .sessions
        .iter()
        .filter(|s| s.session != session)
        .collect();
    let (same, elsewhere): (Vec<&SessionInfo>, Vec<&SessionInfo>) =
        others.iter().partition(|s| here(&s.repo));
    let same: Vec<String> = same
        .iter()
        .map(|s| {
            let task: String = if s.task.is_empty() {
                "not set".into()
            } else {
                text::plain(&s.task, 80)
            };
            format!(
                "- session {} ({}@{}), branch {}, task: {}; last seen {}\n",
                one(&s.session),
                one(&s.user),
                one(&s.machine),
                one(&s.branch),
                task,
                super::state::hms(s.last_seen)
            )
        })
        .collect();
    if same.is_empty() {
        body.push_str("No other sessions are working in this repository.\n");
    }
    lines("Other sessions in this repository:\n", same, &mut body);
    if !elsewhere.is_empty() {
        body.push_str(&format!(
            "{} other sessions are connected in other repositories (wormhole_who lists them).\n",
            elsewhere.len()
        ));
    }
    let mine: Vec<String> = snap
        .delegations
        .iter()
        .filter(|x| x.from_session == session || x.to_session == session)
        .map(|x| {
            let (arrow, other) = if x.from_session == session {
                ("to", &x.to_session)
            } else {
                ("from", &x.from_session)
            };
            let level = if x.level.is_empty() {
                String::new()
            } else {
                format!(", level {}", one(&x.level))
            };
            format!(
                "- request {}: task {} ({}) {arrow} session {}: {}{level}\n",
                x.seq,
                one(&x.task_id),
                one(&x.kind),
                one(other),
                one(&x.status)
            )
        })
        .collect();
    lines("Delegations:\n", mine, &mut body);
    let short = |s: &str| one(&s.chars().take(12).collect::<String>());
    let daemons: Vec<String> = snap
        .daemons
        .iter()
        .map(|x| {
            format!(
                "- {}@{} commit {} target {}: {}{}\n",
                one(&x.user),
                one(&x.machine),
                short(&x.commit),
                if x.target.is_empty() {
                    "none".to_string()
                } else {
                    short(&x.target)
                },
                one(&x.status),
                if x.downgrade { " (DOWNGRADE)" } else { "" }
            )
        })
        .collect();
    lines("Daemons:\n", daemons, &mut body);
    body.push_str("Edits to a leased path get a warning naming the holder. The wormhole_* tools (send, lease, request_transfer) are available if the wormhole MCP server is configured.");
    let block = text::block(
        "wormhole-state",
        &[("as_of", &super::state::hms(now_ms()))],
        &body,
    );
    Ok(text::assemble(&[block]).0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{create_dir_all, write};

    /// A linked worktree at `wt` of the repository whose git dir is `gitdir`, written by hand.
    fn worktree(gitdir: &Path, name: &str, wt: &Path) {
        let admin = gitdir.join("worktrees").join(name);
        create_dir_all(&admin).unwrap();
        write(admin.join("commondir"), "../..\n").unwrap();
        write(admin.join("HEAD"), "ref: refs/heads/f\n").unwrap();
        write(
            admin.join("gitdir"),
            format!("{}\n", wt.join(".git").display()),
        )
        .unwrap();
        create_dir_all(wt.join("src")).unwrap();
        write(wt.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
    }

    fn repo_at(dir: &Path, origin: Option<&str>) {
        create_dir_all(dir.join(".git")).unwrap();
        create_dir_all(dir.join("src")).unwrap();
        write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let cfg = origin.map_or(String::new(), |u| {
            format!("[remote \"origin\"]\n\turl = {u}\n")
        });
        write(dir.join(".git/config"), cfg).unwrap();
    }

    #[test]
    fn resolves_against_the_files_own_worktree() {
        let base = std::env::temp_dir().join(format!("wh-resolve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        create_dir_all(&base).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();
        let proj = base.join("proj");
        repo_at(&proj, Some("git@example.com:team/proj.git"));
        worktree(&proj.join(".git"), "f", &base.join("proj-f"));
        worktree(&proj.join(".git"), "n", &proj.join(".worktrees/n"));
        repo_at(
            &proj.join("vendor/sub"),
            Some("git@example.com:team/sub.git"),
        );
        let lo = base.join("lo");
        repo_at(&lo, None);
        worktree(&lo.join(".git"), "f", &lo.join(".worktrees/f"));
        create_dir_all(base.join("other")).unwrap();

        let r = repo::find(&proj).unwrap();
        let at = |file: &str| resolve(&r, &proj, file);
        let sib = base.join("proj-f/src/lib.rs");
        assert_eq!(
            at(sib.to_str().unwrap()),
            Some((base.join("proj-f"), "src/lib.rs".into()))
        );
        assert_eq!(at("../proj-f/src/lib.rs").unwrap().1, "src/lib.rs");
        assert_eq!(
            at(".worktrees/n/src/lib.rs"),
            Some((proj.join(".worktrees/n"), "src/lib.rs".into()))
        );
        assert_eq!(
            at("vendor/sub/src/x.rs"),
            Some((proj.clone(), "vendor/sub/src/x.rs".into()))
        );
        assert_eq!(at("src/new.rs"), Some((proj.clone(), "src/new.rs".into())));
        assert_eq!(at("../other/x.rs"), None);
        // A planted `.git` with a copied config, or pointing at a real worktree's admin dir,
        // does not re-root a path inside the checkout.
        repo_at(
            &proj.join("src/auth"),
            Some("git@example.com:team/proj.git"),
        );
        assert_eq!(at("src/auth/login.rs").unwrap().1, "src/auth/login.rs");
        create_dir_all(proj.join("src/pay")).unwrap();
        write(
            proj.join("src/pay/.git"),
            format!("gitdir: {}\n", proj.join(".git/worktrees/n").display()),
        )
        .unwrap();
        assert_eq!(at("src/pay/card.rs").unwrap().1, "src/pay/card.rs");

        let r = repo::find(&lo).unwrap();
        assert_eq!(
            resolve(&r, &lo, ".worktrees/f/src/lib.rs"),
            Some((lo.clone(), ".worktrees/f/src/lib.rs".into()))
        );
        worktree(&lo.join(".git"), "s", &base.join("lo-s"));
        assert_eq!(resolve(&r, &lo, "../lo-s/src/lib.rs"), None);
        std::fs::remove_dir_all(&base).unwrap();
    }
}
