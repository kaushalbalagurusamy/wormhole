//! The private lane's daemon side (ADR 0006): the `keys` socket ops, the `send_private` and
//! `read_private` tools, the file-out sweeper and the hook scrub.

use super::{sock::hub_err, state::hms, Daemon};
use crate::private::{self, Header, Sealed};
use crate::proto::*;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

const NEED_HUB: &str = "private messages need a newer hub (no \"private\" capability)";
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
        (None, Some(f)) => {
            let cwd =
                d.st.lock()
                    .unwrap()
                    .sessions
                    .get(session)
                    .and_then(|s| s.cwd.clone());
            let p = match cwd {
                Some(c) => c.join(f),
                None => PathBuf::from(f),
            };
            std::fs::read_to_string(&p).map_err(|e| format!("cannot read body_file: {e}"))?
        }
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
    check_pin(d, &sender, &s("from_public"))?;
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

    #[test]
    fn hook_scrub_drops_private_payloads_only() {
        let v = scrub_hook(json!({"tool_name": "mcp__wormhole__wormhole_send_private",
            "tool_input": {"body": "s3cret"}, "tool_response": "x", "session_id": "s"}));
        assert!(!v.to_string().contains("s3cret") && v["session_id"] == "s");
        let v = scrub_hook(json!({"tool_name": "Edit", "tool_input": {"file_path": "a"}}));
        assert_eq!(v["tool_input"]["file_path"], "a");
    }
}
