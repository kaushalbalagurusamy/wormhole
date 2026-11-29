//! What a self-update restart would otherwise forget: undelivered notices, the known
//! sessions and the event cursor, written to `inbox-snapshot.json` in the socket's private
//! directory just before the exit-75 swap and loaded (then deleted) by the next start.
//!
//! Stopgap, deliberately smaller than ADR 0005 slice 2 (durable hub inboxes): it covers only
//! the planned update restart, not a crash or a reboot, and only notices this daemon already
//! held. Lease tokens, files read and open delegation contracts are still lost.

use super::state::{Notice, State};
use serde_json::{json, Value};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Largest snapshot written or read. Notice text beyond it is dropped, oldest first.
const MAX_BYTES: usize = 4 * 1024 * 1024;
/// Most sessions kept, most recently active first.
const MAX_SESSIONS: usize = 256;
/// Most notices restored per session, as the daemon's own inbox cap (`state::INBOX_MAX`).
const MAX_INBOX: usize = 100;

pub(crate) fn path(dir: &Path) -> PathBuf {
    dir.join("inbox-snapshot.json")
}

fn notice_value(n: &Notice) -> Value {
    json!({"seq": n.seq, "ts": n.ts, "block": n.block, "meta": n.meta, "msg_seq": n.msg_seq})
}

fn to_json(st: &State, budget: usize) -> Value {
    // Live sessions only (as the heartbeat counts them), plus quiet ones still holding
    // notices, so a session that crashed long ago does not come back with every update.
    let live = |s: &super::state::Sess| {
        let idle = s.last_active.elapsed();
        !s.subs.is_empty()
            || idle < Duration::from_secs(1800)
            || (!s.inbox.is_empty() && idle < Duration::from_secs(24 * 3600))
    };
    let mut sessions: Vec<(&String, &super::state::Sess)> =
        st.sessions.iter().filter(|(_, s)| live(s)).collect();
    sessions.sort_by_key(|(_, s)| s.last_active.elapsed());
    sessions.truncate(MAX_SESSIONS);
    // Keep the newest notices that fit the byte budget (block text dominates the size).
    let mut all: Vec<(u64, usize, usize)> = sessions
        .iter()
        .enumerate()
        .flat_map(|(i, (_, s))| s.inbox.iter().enumerate().map(move |(j, n)| (n.seq, i, j)))
        .collect();
    all.sort_by_key(|n| std::cmp::Reverse(n.0));
    let mut keep = std::collections::HashSet::new();
    let mut used = 0usize;
    for (_, i, j) in all {
        let n = &sessions[i].1.inbox[j];
        used += n.block.len()
            + n.meta
                .iter()
                .map(|(k, v)| k.len() + v.len() + 8)
                .sum::<usize>()
            + 64;
        if used > budget {
            break;
        }
        keep.insert((i, j));
    }
    let sessions: Vec<Value> = sessions
        .iter()
        .enumerate()
        .map(|(i, (id, s))| {
            let inbox: Vec<Value> = s
                .inbox
                .iter()
                .enumerate()
                .filter(|(j, _)| keep.contains(&(i, *j)))
                .map(|(_, n)| notice_value(n))
                .collect();
            json!({
                "id": id,
                "cwd": s.cwd,
                "root": s.repo.as_ref().map(|r| &r.root),
                "repo": s.repo.as_ref().map(|r| &r.id),
                "task": s.task,
                "idle_ms": s.last_active.elapsed().as_millis() as u64,
                "seen": s.seen,
                "inbox": inbox,
            })
        })
        .collect();
    json!({"last_seq": st.last_seq, "sessions": sessions})
}

/// Write the snapshot (mode 0600, via a temporary file and a rename).
pub(crate) fn save(st: &State, dir: &Path) -> Result<(), String> {
    use std::io::Write;
    // JSON escaping can outgrow the estimate; trim harder rather than lose everything.
    let mut budget = MAX_BYTES / 2;
    let body = loop {
        let body = to_json(st, budget).to_string();
        if body.len() <= MAX_BYTES {
            break body;
        }
        if budget == 0 {
            return Err("inbox snapshot too large".into());
        }
        budget /= 4;
    };
    let tmp = dir.join("inbox-snapshot.json.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|e| format!("create {}: {e}", tmp.display()))?;
    f.write_all(body.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path(dir)).map_err(|e| e.to_string())
}

/// The state a previous update restart left, or an empty one. The file is removed whether or
/// not it could be used, so a bad file cannot affect every later start.
pub(crate) fn load(dir: &Path) -> State {
    let p = path(dir);
    let raw = read(&p);
    let _ = std::fs::remove_file(&p);
    match raw {
        Ok(Some(v)) => from_json(&v),
        Ok(None) => State::default(),
        Err(e) => {
            eprintln!("wormhole daemon: ignoring inbox snapshot: {e}");
            State::default()
        }
    }
}

fn read(p: &Path) -> Result<Option<Value>, String> {
    let m = match std::fs::symlink_metadata(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
        Ok(m) => m,
    };
    if !m.file_type().is_file() || m.uid() != super::sock::euid() || m.mode() & 0o077 != 0 {
        return Err("not a regular file of this user with mode 600".into());
    }
    if m.len() > MAX_BYTES as u64 {
        return Err("too large".into());
    }
    let s = std::fs::read_to_string(p).map_err(|e| e.to_string())?;
    serde_json::from_str(&s)
        .map(Some)
        .map_err(|e| e.to_string())
}

fn from_json(v: &Value) -> State {
    let mut st = State {
        last_seq: v["last_seq"].as_u64(),
        ..State::default()
    };
    for s in v["sessions"].as_array().into_iter().flatten() {
        let Some(id) = s["id"].as_str().filter(|i| !i.is_empty()) else {
            continue;
        };
        let sess = st.sess(id);
        if let Some(c) = s["cwd"].as_str() {
            sess.cwd = Some(PathBuf::from(c));
            // The repository the session had pinned, else (an older snapshot) found from its cwd.
            let pinned = s["root"]
                .as_str()
                .zip(s["repo"].as_str())
                .and_then(|(root, id)| {
                    crate::repo::find(Path::new(root))
                        .filter(|f| f.root == Path::new(root))
                        .map(|f| crate::repo::RepoInfo { id: id.into(), ..f })
                });
            sess.repo = pinned.or_else(|| crate::repo::find(Path::new(c)));
        }
        sess.task = s["task"].as_str().unwrap_or("").to_string();
        // A snapshot from before `seen` existed: treat its sessions as seen, as that daemon did.
        sess.seen = s["seen"].as_bool().unwrap_or(true);
        let idle = Duration::from_millis(s["idle_ms"].as_u64().unwrap_or(0));
        sess.last_active = Instant::now()
            .checked_sub(idle)
            .unwrap_or_else(Instant::now);
        for n in s["inbox"].as_array().into_iter().flatten() {
            let (Some(seq), Some(block)) = (n["seq"].as_u64(), n["block"].as_str()) else {
                continue;
            };
            if sess.inbox.len() >= MAX_INBOX {
                break;
            }
            // Dedup by seq: the same event can sit in an inbox more than once only as distinct blocks.
            if sess.inbox.iter().any(|o| o.seq == seq && o.block == block) {
                continue;
            }
            let meta = n["meta"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|kv| Some((kv[0].as_str()?.to_string(), kv[1].as_str()?.to_string())))
                .collect();
            sess.inbox.push_back(Notice {
                seq,
                ts: n["ts"].as_u64().unwrap_or(0),
                block: block.to_string(),
                meta,
                msg_seq: n["msg_seq"].as_u64(),
            });
        }
    }
    st
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::state::notice_from;
    use std::os::unix::fs::PermissionsExt;

    fn dir() -> PathBuf {
        // A counter too: parallel tests can read the same clock value.
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "wh-snap-{}-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    fn n(seq: u64, body: &str) -> Notice {
        notice_from(
            seq,
            crate::proto::now_ms(),
            vec![("seq".into(), seq.to_string())],
            "wormhole-message",
            "message",
            body,
            true,
        )
    }

    #[test]
    fn round_trip_restores_sessions_inbox_and_cursor_then_deletes() {
        let d = dir();
        let mut st = State {
            last_seq: Some(42),
            ..State::default()
        };
        let s = st.sess("s1");
        s.touch();
        s.cwd = Some(d.clone());
        s.task = "fixing".into();
        s.notify(n(40, "first"));
        s.notify(n(41, "second"));
        st.sess("s2");
        // Quiet for a day with nothing waiting: not carried over.
        st.sess("gone").last_active = Instant::now() - Duration::from_secs(25 * 3600);
        save(&st, &d).unwrap();
        let m = std::fs::metadata(path(&d)).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o600);

        let back = load(&d);
        assert!(!path(&d).exists());
        assert_eq!(back.last_seq, Some(42));
        assert!(back.sessions.contains_key("s2"));
        assert!(!back.sessions.contains_key("gone"));
        let s = &back.sessions["s1"];
        assert_eq!(s.task, "fixing");
        // Restored sessions stay live, so a restart does not let the hub time them out.
        assert!(back.live_ids().contains(&"s1".to_string()));
        assert!(
            !back.live_ids().contains(&"s2".to_string()),
            "never seen, only created"
        );
        assert_eq!(s.cwd.as_deref(), Some(d.as_path()));
        let seqs: Vec<u64> = s.inbox.iter().map(|n| n.seq).collect();
        assert_eq!(seqs, [40, 41]);
        assert_eq!(s.inbox[0].block, st.sessions["s1"].inbox[0].block);
        assert_eq!(s.inbox[0].msg_seq, Some(40));
        assert_eq!(s.inbox[0].meta, st.sessions["s1"].inbox[0].meta);
        // Restored messages still hold the hub cursor back until they are delivered.
        assert_eq!(back.ack_point(), Some(39));
        // Nothing left: a later start begins empty.
        assert!(load(&d).sessions.is_empty());
    }

    #[test]
    fn restore_keeps_the_pinned_repository() {
        let d = dir();
        let root = d.join("repo");
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        // The cwd is in a nested checkout with its own config, which a fresh find would pick.
        std::fs::create_dir_all(root.join("sub/.git")).unwrap();
        std::fs::write(
            root.join("sub/.git/config"),
            "[wormhole]\n\trepoid = example.com/other/x\n",
        )
        .unwrap();
        let mut st = State::default();
        let s = st.sess("s1");
        s.cwd = Some(root.join("sub"));
        s.repo = Some(crate::repo::RepoInfo {
            id: "example.com/team/proj".into(),
            root: root.clone(),
            branch: "main".into(),
        });
        save(&st, &d).unwrap();
        let back = load(&d);
        let r = back.sessions["s1"].repo.clone().unwrap();
        assert_eq!((r.id.as_str(), r.root), ("example.com/team/proj", root));
    }

    #[test]
    fn duplicate_seq_blocks_are_loaded_once() {
        let d = dir();
        let mut st = State::default();
        st.sess("s1").notify(n(7, "same"));
        st.sess("s1").notify(n(7, "same"));
        st.sess("s1").notify(n(7, "other path"));
        save(&st, &d).unwrap();
        assert_eq!(load(&d).sessions["s1"].inbox.len(), 2);
    }

    #[test]
    fn size_is_bounded_keeping_the_newest() {
        let d = dir();
        let mut st = State::default();
        let big = "x".repeat(1800);
        for i in 0..2000u64 {
            st.sess(&format!("s{}", i % 40)).notify(n(i + 1, &big));
        }
        save(&st, &d).unwrap();
        let len = std::fs::metadata(path(&d)).unwrap().len();
        assert!(len <= MAX_BYTES as u64, "{len}");
        let back = load(&d);
        let seqs: Vec<u64> = back
            .sessions
            .values()
            .flat_map(|s| s.inbox.iter().map(|n| n.seq))
            .collect();
        assert!(seqs.contains(&2000), "newest kept");
        assert!(!seqs.contains(&1), "oldest dropped");
    }

    #[test]
    fn escaping_heavy_text_is_trimmed_not_lost() {
        let d = dir();
        let mut st = State::default();
        // Control characters cost six bytes each once JSON-escaped.
        let ugly = "\u{1}".repeat(1900);
        for i in 0..2000u64 {
            let mut m = n(i + 1, "x");
            m.block = ugly.clone();
            st.sess(&format!("s{}", i % 40)).inbox.push_back(m);
        }
        save(&st, &d).unwrap();
        let back = load(&d);
        assert_eq!(back.sessions.len(), 40);
        assert!(back
            .sessions
            .values()
            .any(|s| s.inbox.iter().any(|n| n.seq == 2000)));
    }

    #[test]
    fn refuses_bad_files_and_removes_them() {
        let d = dir();
        // Readable by others.
        std::fs::write(path(&d), "{\"last_seq\": 5}").unwrap();
        std::fs::set_permissions(path(&d), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(load(&d).last_seq, None);
        assert!(!path(&d).exists());
        // Garbage.
        std::fs::write(path(&d), "not json").unwrap();
        std::fs::set_permissions(path(&d), std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load(&d).last_seq, None);
        assert!(!path(&d).exists());
        // A symlink is not followed.
        let target = d.join("elsewhere");
        std::fs::write(&target, "{\"last_seq\": 5}").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&target, path(&d)).unwrap();
        assert_eq!(load(&d).last_seq, None);
        assert!(target.exists());
        // Too large.
        let f = std::fs::File::create(path(&d)).unwrap();
        f.set_len(MAX_BYTES as u64 + 1).unwrap();
        std::fs::set_permissions(path(&d), std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load(&d).last_seq, None);
        assert!(!path(&d).exists());
    }
}
