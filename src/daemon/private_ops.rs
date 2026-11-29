//! The private lane's daemon side (ADR 0006): the `keys` socket ops, the `send_private` and
//! `read_private` tools, the file-out sweeper and the hook scrub.

use super::{sock::hub_err, state::hms, Daemon};
use crate::private::{self, Header, Sealed};
use crate::proto::*;
use serde_json::{json, Value};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(super) const NEED_HUB: &str = "private messages need a newer hub (no \"private\" capability)";
const MAX_TTL_SECS: u64 = 604_800;

fn need_private(d: &Daemon) -> Result<(), String> {
    if d.link.private.load(Ordering::SeqCst) {
        Ok(())
    } else {
        Err(NEED_HUB.into())
    }
}

fn me(d: &Daemon) -> String {
    format!(
        "{}@{}",
        d.link.user.lock().unwrap(),
        d.link.machine.lock().unwrap()
    )
}

fn file_out_dir(d: &Daemon) -> PathBuf {
    d.private_dir.join(private::FILE_OUT_DIR)
}

/// The pin check of section 1, one writer at a time.
fn check_pin(d: &Daemon, who: &str, public: &str) -> Result<Option<String>, String> {
    let _g = d.pins.lock().unwrap();
    private::check_pin(&d.private_dir, d.cfg.private.first_key, who, public)
}

/// `{"op":"keys"}`: this machine's key and the pins.
pub(super) fn keys(d: &Daemon) -> Result<Value, String> {
    let public = private::public_hex(&d.private_key);
    let pins = {
        let _g = d.pins.lock().unwrap();
        private::load_pins(&d.private_dir)?
    };
    Ok(json!({"fingerprint": private::fingerprint(&public), "public": public, "pins": pins}))
}

/// `{"op":"keys_accept","who":"<user>@<machine>"}`: pin the hub's current key for `who`.
pub(super) async fn keys_accept(d: &Daemon, who: &str) -> Result<Value, String> {
    need_private(d)?;
    let (user, machine) = who
        .rsplit_once('@')
        .filter(|(u, m)| !u.is_empty() && !m.is_empty())
        .ok_or("who must be <user>@<machine>")?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let v = d
        .request(
            Request::Keys {
                to: Target::User(user.into()),
            },
            deadline,
        )
        .await
        .map_err(hub_err)?;
    let public = v["keys"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|k| k["machine"].as_str() == Some(machine))
        .and_then(|k| k["public"].as_str())
        .filter(|p| private::is_hex_len(p, 64))
        .ok_or_else(|| format!("{who} has no published key"))?
        .to_string();
    {
        let _g = d.pins.lock().unwrap();
        private::pin(&d.private_dir, who, &public)?;
    }
    Ok(json!({"pinned": public}))
}

fn parse_target(to: &str) -> Result<Target, String> {
    const REFUSED: &str =
        "private messages go to session:<id> or user:<login> only; role: and all are refused";
    match to.split_once(':') {
        Some(("session", id)) if !id.is_empty() => Ok(Target::Session(id.into())),
        Some(("user", u)) if !u.is_empty() => Ok(Target::User(u.into())),
        _ => Err(REFUSED.into()),
    }
}

/// The body from `body` or `body_file` (relative to the session's directory).
fn body_arg(d: &Daemon, session: &str, args: &Value) -> Result<String, String> {
    let body = match (args["body"].as_str(), args["body_file"].as_str()) {
        (Some(b), None) => b.to_string(),
        (None, Some(f)) => read_body_file(d, session, f)?,
        _ => return Err("give body or body_file, not both".into()),
    };
    if body.trim().is_empty() {
        return Err("empty message".into());
    }
    if body.len() > MAX_BODY {
        return Err(format!("private body too large (max {MAX_BODY} bytes)"));
    }
    Ok(body)
}

const PROTECTED: &str = "body_file is a protected file";
const OUTSIDE: &str = "body_file is outside the repository";
const NO_FILE: &str = "body_file must name a file in the repository";
const CHANGED: &str = "body_file changed while it was read";

fn cannot(e: std::io::Error) -> String {
    format!("cannot read body_file: {e}")
}

/// `f` resolved inside the canonical repository `root` (symlinks followed), never under the
/// daemon's canonical directory `state`.
fn confine(root: &Path, state: &Path, f: &str) -> Result<PathBuf, String> {
    let rel = Path::new(f);
    if rel.is_absolute() || rel.components().any(|c| c == Component::ParentDir) {
        return Err("body_file must be a path relative to the repository".into());
    }
    if crate::delegation::normalize_path(f).is_none() {
        return Err(NO_FILE.into());
    }
    let p = std::fs::canonicalize(root.join(rel)).map_err(cannot)?;
    within(root, state, &p)?;
    Ok(p)
}

/// The repository-relative form of the canonical path `p`, refused outside `root` or under
/// `state`.
fn within(root: &Path, state: &Path, p: &Path) -> Result<String, String> {
    let rel = p.strip_prefix(root).map_err(|_| OUTSIDE.to_string())?;
    if p.starts_with(state) {
        return Err(PROTECTED.into());
    }
    if rel.as_os_str().is_empty() {
        return Err(NO_FILE.into());
    }
    Ok(rel.to_string_lossy().into_owned())
}

/// The path an open file really has, from its descriptor.
#[cfg(target_os = "macos")]
fn fd_path(f: &std::fs::File) -> std::io::Result<PathBuf> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    let mut buf = [0u8; libc::PATH_MAX as usize];
    // SAFETY: F_GETPATH writes at most MAXPATHLEN (PATH_MAX, 1024) bytes, NUL-terminated,
    // into `buf`, which is that long; the descriptor stays open for the call.
    let r = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETPATH, buf.as_mut_ptr()) };
    if r == -1 {
        return Err(std::io::Error::last_os_error());
    }
    let n = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Ok(PathBuf::from(std::ffi::OsStr::from_bytes(&buf[..n])))
}

#[cfg(target_os = "linux")]
fn fd_path(f: &std::fs::File) -> std::io::Result<PathBuf> {
    use std::os::fd::AsRawFd;
    std::fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd()))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn fd_path(_: &std::fs::File) -> std::io::Result<PathBuf> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// The file actually opened: its real path is confined like the requested one and still
/// names the opened inode. Returns its repository-relative path.
fn check_opened(file: &std::fs::File, root: &Path, state: &Path) -> Result<String, String> {
    use std::os::unix::fs::MetadataExt;
    let real = fd_path(file).map_err(cannot)?;
    let opened = file.metadata().map_err(cannot)?;
    let now = std::fs::metadata(&real).map_err(|_| CHANGED.to_string())?;
    if (opened.dev(), opened.ino()) != (now.dev(), now.ino()) {
        return Err(CHANGED.into());
    }
    within(root, state, &real)
}

#[cfg(test)]
thread_local! {
    /// Runs between the path checks and the open, to race them in tests.
    static BEFORE_OPEN: std::cell::RefCell<Option<Box<dyn Fn()>>> = const { std::cell::RefCell::new(None) };
}

/// The text of `body_file` `f` in repository `root`: confined, a regular file, not under the
/// daemon directory `state` and not `denied` (by repository-relative path), checked on the
/// path and again on the opened file, at most `MAX_BODY` bytes.
fn open_confined(
    root: &Path,
    state: &Path,
    f: &str,
    denied: &dyn Fn(&str) -> bool,
) -> Result<String, String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let root = std::fs::canonicalize(root).map_err(cannot)?;
    let state = std::fs::canonicalize(state).unwrap_or_else(|_| state.to_path_buf());
    let p = confine(&root, &state, f)?;
    if denied(&within(&root, &state, &p)?) {
        return Err(PROTECTED.into());
    }
    let too_large = || format!("private body too large (max {MAX_BODY} bytes)");
    let m = std::fs::symlink_metadata(&p).map_err(cannot)?;
    if !m.is_file() {
        return Err("body_file is not a regular file".into());
    }
    if m.len() > MAX_BODY as u64 {
        return Err(too_large());
    }
    #[cfg(test)]
    BEFORE_OPEN.with(|h| {
        if let Some(h) = h.borrow().as_ref() {
            h()
        }
    });
    // O_NONBLOCK so a file swapped for a FIFO after the check cannot hang the daemon.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&p)
        .map_err(cannot)?;
    let fm = file.metadata().map_err(cannot)?;
    if !fm.is_file() {
        return Err("body_file is not a regular file".into());
    }
    // A hard link carries no path back to the file it shares, so no path check can confine it.
    if std::os::unix::fs::MetadataExt::nlink(&fm) > 1 {
        return Err("body_file has more than one link; refused".into());
    }
    if denied(&check_opened(&file, &root, &state)?) {
        return Err(PROTECTED.into());
    }
    let mut body = String::new();
    file.take(MAX_BODY as u64 + 1)
        .read_to_string(&mut body)
        .map_err(cannot)?;
    if body.len() > MAX_BODY {
        return Err(too_large());
    }
    Ok(body)
}

/// The text of a `body_file` in the session's repository.
fn read_body_file(d: &Daemon, session: &str, f: &str) -> Result<String, String> {
    let root =
        d.st.lock()
            .unwrap()
            .sessions
            .get(session)
            .and_then(|s| s.repo.as_ref().map(|r| r.root.clone()))
            .ok_or("body_file needs a session in a git repository")?;
    // A policy that does not load refuses: falling back to defaults could allow what it denies.
    let policy = match &d.cfg.delegation_policy {
        Some(p) => Some(
            crate::delegation::Policy::load(p)
                .map_err(|e| format!("body_file refused: delegation policy: {e}"))?,
        ),
        None => None,
    };
    open_confined(&root, &d.private_dir, f, &|rel| {
        super::hooks::is_protected(d, session, rel) || deny_hit(policy.as_ref(), rel)
    })
}

/// The built-in secret globs always, plus a configured policy's denylist: a policy can only
/// add denials here, never drop the defaults.
fn deny_hit(policy: Option<&crate::delegation::Policy>, rel: &str) -> bool {
    let lower = crate::delegation::normalize_path(rel)
        .unwrap_or_else(|| rel.to_string())
        .to_lowercase();
    crate::delegation::DEFAULT_DENY_PATHS
        .iter()
        .any(|g| crate::glob::matches(g, &lower))
        || policy.is_some_and(|p| p.denied_path(rel).is_some())
}

/// The `send_private` tool: every check before anything private is sent, then one sealed
/// copy per recipient machine. The reply never holds the body.
pub(super) async fn send(
    d: &Daemon,
    session: &str,
    args: &Value,
    deadline: Instant,
) -> Result<String, String> {
    need_private(d)?;
    let to = parse_target(args["to"].as_str().ok_or("missing to")?)?;
    let body = body_arg(d, session, args)?;
    let ttl_ms = match args["ttl_seconds"].as_u64().unwrap_or(0) {
        t if t > MAX_TTL_SECS => {
            return Err("ttl_seconds must be at most 604800 (7 days)".into());
        }
        0 => d.cfg.private.ttl.as_millis() as u64,
        t => t * 1000,
    };
    let burn = args["burn"].as_bool().unwrap_or(d.cfg.private.burn);
    let v = d
        .request(Request::Keys { to: to.clone() }, deadline)
        .await
        .map_err(hub_err)?;
    let keys: Vec<(String, String, String)> = v["keys"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|k| {
            Some((
                k["user"].as_str()?.to_string(),
                k["machine"].as_str()?.to_string(),
                k["public"].as_str()?.to_string(),
            ))
        })
        .collect();
    let skipped: Vec<String> = v["skipped"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m.as_str().map(str::to_string))
        .collect();
    if keys.is_empty() {
        return Err(match &to {
            Target::User(u) => {
                format!("{u} has no machine that accepts private messages; nothing was sent")
            }
            Target::Session(id) => format!(
                "session {id} is on a machine that does not accept private messages; nothing was sent"
            ),
            Target::Broadcast => NEED_HUB.into(),
        });
    }
    let mut notes = Vec::new();
    for (u, m, p) in &keys {
        if let Some(n) = check_pin(d, &format!("{u}@{m}"), p)? {
            notes.push(n);
        }
    }
    let id = private::new_id();
    let expires = now_ms() + ttl_ms;
    let from = me(d);
    let mut items = Vec::new();
    for (u, m, p) in &keys {
        let sealed = Sealed {
            header: Header {
                id: id.clone(),
                from: from.clone(),
                to: format!("{u}@{m}"),
                expires,
            },
            body: body.clone(),
        };
        let plain = serde_json::to_vec(&sealed).map_err(|e| e.to_string())?;
        items.push(PrivateItem {
            machine: m.clone(),
            ct: private::seal(&d.private_key, p, &plain)?,
        });
    }
    // The connection may have moved to another hub while the keys were fetched.
    need_private(d)?;
    let v = d
        .request(
            Request::SendPrivate {
                session: session.into(),
                to,
                id,
                expires,
                burn,
                items,
            },
            deadline,
        )
        .await
        .map_err(hub_err)?;
    let names: Vec<String> = keys.iter().map(|(u, m, _)| format!("{u}@{m}")).collect();
    let (n, seq) = (keys.len(), &v["seq"]);
    let mut out = if skipped.is_empty() {
        format!("sent privately (item {seq}) to {n} machine(s): ")
    } else {
        format!(
            "sent privately (item {seq}), sealed for {n} of {} machines: ",
            n + skipped.len()
        )
    };
    out.push_str(&format!("{}; expires {}", names.join(", "), hms(expires)));
    for l in notes.into_iter().chain(
        skipped
            .iter()
            .map(|m| format!("{m} has no key and was skipped")),
    ) {
        out.push('\n');
        out.push_str(&l);
    }
    Ok(out)
}

/// The `read_private` tool: fetch, check the sender's pin, open, check the sealed header
/// against the hub's envelope, hand the body out, then acknowledge.
pub(super) async fn read(
    d: &Daemon,
    session: &str,
    args: &Value,
    deadline: Instant,
) -> Result<String, String> {
    need_private(d)?;
    let seq = args["id"].as_u64().ok_or("id must be the item number")?;
    let v = d
        .request(
            Request::PrivateFetch {
                session: session.into(),
                seq,
            },
            deadline,
        )
        .await
        .map_err(hub_err)?;
    let s = |k: &str| v[k].as_str().unwrap_or("").to_string();
    let sender = format!("{}@{}", s("from_user"), s("from_machine"));
    let expires = v["expires"].as_u64().unwrap_or(0);
    let plain = private::open(&d.private_key, &s("from_public"), &s("ct")).ok_or_else(|| {
        format!("item {seq} could not be opened: it was altered or not sealed for this machine")
    })?;
    let want = Header {
        id: s("id"),
        from: sender.clone(),
        to: me(d),
        expires,
    };
    let sealed = serde_json::from_slice::<Sealed>(&plain)
        .ok()
        .filter(|x| x.header == want)
        .ok_or_else(|| {
            format!("item {seq}'s sealed header does not match the hub's envelope; refused")
        })?;
    // Pinned only once the item opened and matched, so a bad key is never pinned on first use.
    check_pin(d, &sender, &s("from_public"))?;
    let shown = crate::text::plain(&sender, MAX_FIELD);
    let inline = args["inline"].as_bool().unwrap_or(false) || !d.cfg.private.file_out;
    let out = if inline {
        format!("Private item {seq} from {shown}:\n{}", sealed.body)
    } else {
        let p = private::write_file_out(&file_out_dir(d), seq, expires, &sealed.body)?;
        format!(
            "Private item {seq} from {shown} saved to {} (mode 600; deleted at {}). Read the file only if you need the value.",
            p.display(),
            hms(expires)
        )
    };
    d.request(
        Request::PrivateAck {
            session: session.into(),
            seq,
        },
        deadline,
    )
    .await
    .map_err(hub_err)?;
    Ok(out)
}

/// Delete file-outs past their item's expiry.
pub(super) async fn sweep_file_outs(d: Arc<Daemon>) {
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    loop {
        tick.tick().await;
        private::sweep_file_outs(&file_out_dir(&d), Some(now_ms()));
    }
}

/// The private tools' inputs and outputs hold the plaintext; hooks never read or keep them.
pub(super) fn scrub_hook(mut input: Value) -> Value {
    let name = input["tool_name"].as_str().unwrap_or("");
    if name.ends_with("wormhole_send_private") || name.ends_with("wormhole_read_private") {
        if let Some(o) = input.as_object_mut() {
            o.remove("tool_input");
            o.remove("tool_response");
        }
    }
    input
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_targets_are_session_or_user_only() {
        assert_eq!(
            parse_target("session:s1").unwrap(),
            Target::Session("s1".into())
        );
        assert_eq!(
            parse_target("user:bob").unwrap(),
            Target::User("bob".into())
        );
        for bad in ["all", "role:lead", "bob", "user:", "broadcast"] {
            assert!(
                parse_target(bad)
                    .unwrap_err()
                    .contains("role: and all are refused"),
                "{bad}"
            );
        }
    }

    fn body_file_dirs(name: &str) -> (PathBuf, PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!("wh-bodyfile-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("repo/.run")).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();
        std::fs::write(base.join("repo/secret.txt"), "s").unwrap();
        std::fs::write(base.join("repo/.run/private-key"), "k").unwrap();
        std::fs::write(base.join("outside.txt"), "outside").unwrap();
        (base.clone(), base.join("repo"), base.join("repo/.run"))
    }

    #[test]
    fn body_file_stays_in_the_repository_and_out_of_the_daemon_directory() {
        let (base, repo, state) = body_file_dirs("paths");
        std::os::unix::fs::symlink(base.join("outside.txt"), repo.join("link")).unwrap();
        let read = |f: &str| open_confined(&repo, &state, f, &|_| false);
        assert_eq!(read("secret.txt").unwrap(), "s");
        assert_eq!(
            read("/etc/hosts").unwrap_err(),
            "body_file must be a path relative to the repository"
        );
        assert_eq!(
            read("../outside.txt").unwrap_err(),
            "body_file must be a path relative to the repository"
        );
        assert_eq!(read("link").unwrap_err(), OUTSIDE);
        assert_eq!(read(".run/private-key").unwrap_err(), PROTECTED);
        assert!(read("missing")
            .unwrap_err()
            .starts_with("cannot read body_file: "));
        let denied = open_confined(&repo, &state, "secret.txt", &|rel| rel == "secret.txt");
        assert_eq!(denied.unwrap_err(), PROTECTED);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn body_file_refuses_secret_globs_and_empty_paths() {
        for rel in [
            ".env",
            "config/.env.local",
            "certs/server.PEM",
            ".git/config",
            "a/secrets/x",
        ] {
            assert!(deny_hit(None, rel), "{rel}");
        }
        assert!(!deny_hit(None, "src/notes.txt"));
        let (base, repo, state) = body_file_dirs("empty");
        for f in ["", ".", "./", "x/.."] {
            let e = open_confined(&repo, &state, f, &|_| false).unwrap_err();
            assert!(
                e == NO_FILE || e.contains("relative to the repository"),
                "{f:?}: {e}"
            );
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_opened_file_is_checked_not_only_its_path() {
        let (base, repo, state) = body_file_dirs("opened");
        let outside = std::fs::File::open(base.join("outside.txt")).unwrap();
        assert_eq!(check_opened(&outside, &repo, &state).unwrap_err(), OUTSIDE);
        let inside = std::fs::File::open(repo.join("secret.txt")).unwrap();
        assert_eq!(check_opened(&inside, &repo, &state).unwrap(), "secret.txt");
        // Swap the checked file for a symlink to an outside file just before the open.
        let (target, link) = (base.join("outside.txt"), repo.join("secret.txt"));
        BEFORE_OPEN.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                std::fs::remove_file(&link).unwrap();
                std::os::unix::fs::symlink(&target, &link).unwrap();
            }))
        });
        let r = open_confined(&repo, &state, "secret.txt", &|_| false);
        BEFORE_OPEN.with(|h| *h.borrow_mut() = None);
        assert!(r.is_err(), "{r:?}");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn hook_scrub_drops_private_payloads_only() {
        let v = scrub_hook(json!({"tool_name": "mcp__wormhole__wormhole_send_private",
            "tool_input": {"body": "s3cret"}, "tool_response": "x", "session_id": "s"}));
        assert!(!v.to_string().contains("s3cret") && v["session_id"] == "s");
        let v = scrub_hook(json!({"tool_name": "Edit", "tool_input": {"file_path": "a"}}));
        assert_eq!(v["tool_input"]["file_path"], "a");
    }
}
