//! Shell-edit detection: a `git status` snapshot of the session's worktree before a `Bash`
//! call and another after it nominate the paths to stat; the ones whose file state changed
//! are leased and reported like an Edit, after the fact.

use super::{Daemon, HubError};
use crate::proto::*;
use crate::text;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

/// Most `git status` entries read per snapshot.
const MAX_ENTRIES: usize = 5000;
/// Most snapshots pending per session: a denied or failed call never gets a `PostToolUse`.
pub(super) const MAX_PENDING: usize = 8;

/// Size, mtime and the later of mtime and ctime; `None` when the file is missing.
type Stat = Option<(u64, SystemTime, SystemTime)>;

pub(crate) struct Snap {
    pub tool_use_id: String,
    pub t0: SystemTime,
    /// Canonical worktree root the snapshot was taken in.
    pub root: PathBuf,
    pub repo: String,
    pub files: BTreeMap<String, Stat>,
    pub truncated: bool,
    /// Paths other sessions reported as Edit-tool edits under `root` while this was pending.
    pub others: HashSet<String>,
}

/// Root-relative paths in `git status --porcelain=v1 -z --no-renames` output, and whether
/// the list was cut at `MAX_ENTRIES`.
fn parse(out: &[u8]) -> (Vec<String>, bool) {
    let mut paths = Vec::new();
    for e in out.split(|&b| b == 0).filter(|e| e.len() > 3) {
        if paths.len() == MAX_ENTRIES {
            return (paths, true);
        }
        // A name that is not UTF-8 cannot be leased; skip it.
        if let Ok(p) = std::str::from_utf8(&e[3..]) {
            paths.push(p.to_string());
        }
    }
    (paths, false)
}

async fn status(root: &Path, deadline: Instant) -> Option<(Vec<String>, bool)> {
    let mut cmd = tokio::process::Command::new("git");
    cmd.args(["--no-optional-locks", "-c", "core.fsmonitor=false"])
        .args(["-c", "core.untrackedCache=false", "-C"])
        .arg(root)
        .args([
            "status",
            "--porcelain=v1",
            "-z",
            "--no-renames",
            "--ignore-submodules=all",
        ])
        .arg("--untracked-files=all")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    // `output()` would re-pipe stderr; spawn keeps it null. A timeout drops (kills) the child.
    let child = cmd.spawn().ok()?;
    let out = tokio::time::timeout_at(deadline.into(), child.wait_with_output())
        .await
        .ok()?
        .ok()?;
    out.status.success().then(|| parse(&out.stdout))
}

/// `None` for a directory (a submodule or nested repository is listed as one).
fn stat(root: &Path, rel: &str) -> Option<Stat> {
    use std::os::unix::fs::MetadataExt;
    let Ok(m) = std::fs::symlink_metadata(root.join(rel)) else {
        return Some(None);
    };
    if m.is_dir() {
        return None;
    }
    let mtime = m.modified().ok()?;
    let ctime = SystemTime::UNIX_EPOCH
        + std::time::Duration::new(m.ctime().max(0) as u64, m.ctime_nsec().max(0) as u32);
    Some(Some((m.len(), mtime, mtime.max(ctime))))
}

fn stat_all<'a>(root: &Path, paths: impl Iterator<Item = &'a String>) -> BTreeMap<String, Stat> {
    paths
        .filter_map(|p| stat(root, p).map(|s| (p.clone(), s)))
        .collect()
}

/// Paths whose file changed: one listed before whose (exists, size, mtime) differs now, or
/// one listed only after that is missing now or was modified or renamed since `t0`.
fn changed(
    t0: SystemTime,
    before: &BTreeMap<String, Stat>,
    now: &BTreeMap<String, Stat>,
) -> Vec<String> {
    let key = |s: &Stat| s.map(|(len, m, _)| (len, m));
    now.iter()
        .filter(|(p, s)| match before.get(*p) {
            Some(b) => key(b) != key(s),
            // shortcut: a clean file another process touched during the call is attributed
            // to it, and on a filesystem with coarse timestamps an edit in the same tick as
            // t0 may be missed; upgrade with a file watcher if either shows up in practice.
            None => s.is_none_or(|(_, _, newest)| newest >= t0),
        })
        .map(|(p, _)| p.clone())
        .collect()
}

/// `PreToolUse(Bash)`: snapshot the session's worktree, keyed by `tool_use_id`. Fails open.
pub(super) async fn pre(d: &Daemon, session: &str, input: &Value, deadline: Instant) {
    let ti = &input["tool_input"];
    let id = input["tool_use_id"].as_str().unwrap_or("");
    if input["tool_name"] != "Bash"
        || id.is_empty()
        || id.len() > MAX_FIELD
        || ti["run_in_background"].as_bool() == Some(true)
    {
        return;
    }
    let Some(r) =
        d.st.lock()
            .unwrap()
            .sessions
            .get(session)
            .and_then(|s| s.repo.clone())
    else {
        return;
    };
    let Ok(root) = std::fs::canonicalize(&r.root) else {
        return;
    };
    let t0 = SystemTime::now();
    let Some((listed, truncated)) = status(&root, deadline).await else {
        return;
    };
    let snap = Snap {
        tool_use_id: id.to_string(),
        t0,
        files: stat_all(&root, listed.iter()),
        root,
        repo: r.id,
        truncated,
        others: HashSet::new(),
    };
    let mut st = d.st.lock().unwrap();
    let pending = &mut st.sess(session).shell;
    pending.retain(|s| s.tool_use_id != id);
    if pending.len() >= MAX_PENDING {
        pending.pop_front();
    }
    pending.push_back(snap);
}

/// An Edit-tool edit by `session` of `rel` under `root`: other sessions' pending snapshots of
/// the same worktree will not report it as theirs.
pub(super) fn note_edit(d: &Daemon, session: &str, root: &Path, rel: &str) {
    let mut st = d.st.lock().unwrap();
    for (id, s) in st.sessions.iter_mut() {
        if id != session {
            for snap in s.shell.iter_mut().filter(|snap| snap.root == root) {
                snap.others.insert(rel.to_string());
            }
        }
    }
}

/// `PostToolUse(Bash)`: lease and report the paths the call changed. Returns the warnings.
pub(super) async fn post(
    d: &Daemon,
    session: &str,
    input: &Value,
    hub_ok: bool,
    deadline: Instant,
) -> String {
    let id = input["tool_use_id"].as_str().unwrap_or("");
    if input["tool_name"] != "Bash" || id.is_empty() {
        return String::new();
    }
    let snap = {
        let mut st = d.st.lock().unwrap();
        let Some(s) = st.sessions.get_mut(session) else {
            return String::new();
        };
        let Some(i) = s.shell.iter().position(|s| s.tool_use_id == id) else {
            return String::new();
        };
        s.shell.remove(i)
    };
    let Some(snap) = snap else {
        return String::new();
    };
    let Some((listed, truncated)) = status(&snap.root, deadline).await else {
        return String::new();
    };
    let now = stat_all(&snap.root, snap.files.keys().chain(listed.iter()));
    let mut paths: Vec<String> = changed(snap.t0, &snap.files, &now)
        .into_iter()
        .filter(|p| p.len() <= MAX_FIELD && !snap.others.contains(p))
        // Cleaned as `tool_path` cleans, so the scope is the one an Edit would take.
        .map(|p| text::plain(&p, MAX_FIELD))
        .collect();
    paths.sort();
    paths.dedup();
    let mut notes = Vec::new();
    if snap.truncated || truncated {
        notes.push(format!("[wormhole] The working tree has more than {MAX_ENTRIES} changed files, so some files your command changed may not have been checked."));
    }
    let more = paths.len().saturating_sub(MAX_PATHS);
    paths.truncate(MAX_PATHS);
    if more > 0 {
        notes.push(format!(
            "[wormhole] Your command changed {more} more files that were not checked."
        ));
    }
    if paths.is_empty() || !hub_ok {
        return notes.join("\n\n");
    }
    let protected = |rel: &str| super::hooks::is_protected_at(d, &snap.root, rel);
    let ttl_ms = d.cfg.lease_ttl.as_millis() as u64;
    let last = d.st.lock().unwrap().last_seq.unwrap_or(0);
    let mut warnings = Vec::new();
    for (i, rel) in paths.iter().enumerate() {
        if Instant::now() >= deadline {
            notes.push(format!("[wormhole] The hub did not answer in time, so {} more files your command changed were not checked.", paths.len() - i));
            break;
        }
        let acquire = Request::LeaseAcquire {
            session: session.into(),
            repo: snap.repo.clone(),
            scope: rel.clone(),
            ttl_ms,
        };
        let r = d.request(acquire, deadline).await;
        let key = (snap.repo.clone(), rel.clone());
        let res = match r {
            Err(HubError::Unavailable) => {
                notes.push(format!("[wormhole] The hub did not answer, so {} files your command changed were not lease-checked.", paths.len() - i));
                break;
            }
            Err(HubError::Rejected(_)) => None,
            Ok(v) => serde_json::from_value::<LeaseResult>(v).ok(),
        };
        let mut st = d.st.lock().unwrap();
        let s = st.sess(session);
        // Your own change counts as having read the result.
        s.reads.insert(key.clone(), last);
        match res {
            Some(LeaseResult::Granted { lease }) => {
                s.tokens.insert(key, lease.token);
            }
            Some(LeaseResult::Held { lease }) => {
                warnings.push(held_text(&lease, rel, &snap.repo, protected(rel)))
            }
            None => {}
        }
    }
    let summary = format!("edited {} (shell)", paths.join(", "));
    let req = Request::Activity {
        session: session.into(),
        kind: "edit".into(),
        repo: snap.repo.clone(),
        paths,
        summary,
    };
    let _ = d.request(req, deadline).await;
    warnings.extend(notes);
    warnings.join("\n\n")
}

fn held_text(l: &LeaseInfo, rel: &str, repo: &str, protected: bool) -> String {
    let a = text::attr;
    let mut t = format!(
        "WARNING from wormhole: {rel} in {} changed while your command ran, and it is leased by another session: {} ({}@{}), scope {}. Tell them (wormhole_send) or revert the change.",
        a(repo),
        a(&l.session),
        a(&l.user),
        a(&l.machine),
        a(&l.scope),
    );
    if protected {
        t.push_str(" It is a protected path; the change could not be refused, because shell edits are only seen after they run.");
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn parses_porcelain_z() {
        let (p, cut) = parse(b" M src/a.rs\0?? new file.txt\0D  gone\0");
        assert_eq!(p, ["src/a.rs", "new file.txt", "gone"]);
        assert!(!cut);
        let many: Vec<u8> = (0..MAX_ENTRIES + 1)
            .flat_map(|i| format!("?? f{i}\0").into_bytes())
            .collect();
        let (p, cut) = parse(&many);
        assert_eq!(p.len(), MAX_ENTRIES);
        assert!(cut);
    }

    #[test]
    fn changed_compares_state_not_status() {
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let old = t0 - Duration::from_secs(10);
        let new = t0 + Duration::from_millis(1);
        let m = |v: &[(&str, Stat)]| -> BTreeMap<String, Stat> {
            v.iter().map(|(p, s)| (p.to_string(), *s)).collect()
        };
        let before = m(&[
            ("dirty_same", Some((5, old, old))),
            ("dirty_again", Some((5, old, old))),
            ("dirty_removed", Some((5, old, old))),
        ]);
        let now = m(&[
            ("dirty_same", Some((5, old, old))), // git add / commit: no change
            ("dirty_again", Some((6, new, new))), // edited again
            ("dirty_removed", None),             // deleted
            ("clean_edited", Some((1, new, new))), // sed -i on a clean file
            ("moved_to", Some((1, old, new))),   // git mv keeps mtime, not ctime
            ("clean_gone", None),                // a clean tracked file deleted
            ("committed_old", Some((1, old, old))), // listed after, untouched
        ]);
        assert_eq!(
            changed(t0, &before, &now),
            [
                "clean_edited",
                "clean_gone",
                "dirty_again",
                "dirty_removed",
                "moved_to"
            ]
        );
    }
}
