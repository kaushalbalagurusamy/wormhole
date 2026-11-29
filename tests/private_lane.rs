//! ADR 0006 slices 1 to 3: the private lane. Written from `docs/slices/private-lane-v1/spec.md`
//! before the implementation; protected from the implementer.

mod common;

use common::*;
use crypto_box::aead::{Aead, AeadCore, OsRng};
use crypto_box::{PublicKey, SalsaBox, SecretKey};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message;
use wormhole::daemon::{self, DaemonHandle, FirstKey, PrivateConfig};
use wormhole::hub::{self, identity::IdentityConfig, HubConfig, HubHandle};
use wormhole::proto::now_ms;

const SECRET: &str = "SECRET-7f3a9c-do-not-leak";
const NEWER_HUB: &str = "private messages need a newer hub (no \"private\" capability)";

struct P {
    hub: HubHandle,
    a: DaemonHandle,
    b: DaemonHandle,
    repo_a: PathBuf,
    repo_b: PathBuf,
    dir: PathBuf,
}

async fn start_hub_priv(dir: &Path, log_row: bool) -> HubHandle {
    hub::start(HubConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        db: dir.join("hub.sqlite"),
        identity: IdentityConfig::Static,
        hostnames: vec![],
        allow_users: vec![],
        tls: None,
        log_max_entries: hub::DEFAULT_LOG_MAX_ENTRIES,
        log_max_age_secs: hub::DEFAULT_LOG_MAX_AGE_SECS,
        target_file: None,
        private_log_row: log_row,
    })
    .await
    .unwrap()
}

async fn start_daemon(dir: &Path, hub: &HubHandle, who: &str, p: PrivateConfig) -> DaemonHandle {
    let mut c = daemon_config(dir, format!("ws://{}/ws", hub.addr), who, &Opts::default());
    c.private = p;
    let d = daemon::start(c).await.unwrap();
    wait_connected(&d).await;
    d
}

/// Hub, alice on machine-a with session `sa`, bob on machine-b with session `sb`, both keys published.
async fn setup_with(pa: PrivateConfig, pb: PrivateConfig, log_row: bool) -> P {
    let dir = tmpdir();
    let hub = start_hub_priv(&dir, log_row).await;
    let a = start_daemon(&dir, &hub, "alice@machine-a", pa).await;
    let b = start_daemon(&dir, &hub, "bob@machine-b", pb).await;
    let repo_a = make_repo(&dir.join("a/proj"));
    let repo_b = make_repo(&dir.join("b/proj"));
    hook(&a, session_start("sa", &repo_a)).await;
    hook(&b, session_start("sb", &repo_b)).await;
    wait_key(&hub, "alice").await;
    wait_key(&hub, "bob").await;
    P {
        hub,
        a,
        b,
        repo_a,
        repo_b,
        dir,
    }
}

async fn setup() -> P {
    setup_with(PrivateConfig::default(), PrivateConfig::default(), true).await
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

/// The hub's key directory for `user`.
async fn keys_of(hub: &HubHandle, user: &str) -> Value {
    let mut r = Raw::connect(hub.addr, "probe@machine-p", &["private"]).await;
    r.req(json!({"type": "keys", "to": {"kind": "user", "id": user}}))
        .await
        .unwrap()
}

async fn wait_key(hub: &HubHandle, user: &str) -> String {
    eventually(5, || async {
        keys_of(hub, user).await["keys"][0]["public"]
            .as_str()
            .map(str::to_string)
    })
    .await
}

async fn op(d: &DaemonHandle, op: &str, args: Value) -> Result<Value, String> {
    client(d).await.call(op, args).await
}

async fn send_priv(d: &DaemonHandle, session: &str, args: Value) -> Result<String, String> {
    tool(d, session, "send_private", args).await
}

async fn read_priv(d: &DaemonHandle, session: &str, args: Value) -> Result<String, String> {
    tool(d, session, "read_private", args).await
}

fn item(reply: &str) -> u64 {
    num_after(reply, "item")
}

/// Rows in the hub's `private_items` table.
fn rows(dir: &Path) -> i64 {
    let c = rusqlite::Connection::open_with_flags(
        dir.join("hub.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    c.query_row("SELECT COUNT(*) FROM private_items", [], |r| r.get(0))
        .unwrap()
}

/// Every byte the hub has on disk: the database and its WAL and shared-memory files.
fn hub_files_contain(dir: &Path, needle: &str) -> bool {
    ["hub.sqlite", "hub.sqlite-wal", "hub.sqlite-shm"]
        .iter()
        .filter_map(|f| std::fs::read(dir.join(f)).ok())
        .any(|b| b.windows(needle.len()).any(|w| w == needle.as_bytes()))
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

/// Every event frame a fresh connection as `who` is replayed from sequence 0, read for `ms`.
async fn replayed(addr: std::net::SocketAddr, who: &str, ms: u64) -> Vec<Value> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut req = format!("ws://{addr}/ws").into_client_request().unwrap();
    req.headers_mut()
        .insert(wormhole::proto::STATIC_ID_HEADER, who.parse().unwrap());
    let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let (mut tx, mut rx) = ws.split();
    tx.send(Message::Text(
        json!({"op": "resume", "from": 0}).to_string().into(),
    ))
    .await
    .unwrap();
    let mut out = Vec::new();
    let end = tokio::time::Instant::now() + Duration::from_millis(ms);
    while let Ok(Some(Ok(m))) = tokio::time::timeout_at(end, rx.next()).await {
        if let Message::Text(t) = m {
            let v: Value = serde_json::from_str(&t).unwrap_or_default();
            if v["op"] == "event" {
                out.push(v["event"].clone());
            }
        }
    }
    out
}

fn has_private(frames: &[Value]) -> bool {
    frames
        .iter()
        .any(|f| f["kind"] == "msg.private" || f["event"]["kind"] == "msg.private")
}

// ---------------------------------------------------------------- slice 1: keys

#[tokio::test]
async fn key_file_is_private_and_survives_a_restart() {
    let dir = tmpdir();
    let hub = start_hub_priv(&dir, true).await;
    let a = start_daemon(&dir, &hub, "alice@machine-a", PrivateConfig::default()).await;
    let k1 = op(&a, "keys", json!({})).await.unwrap();
    let public = k1["public"].as_str().unwrap().to_string();
    assert!(is_hex64(&public), "{k1}");
    assert_eq!(k1["fingerprint"], json!(&public[..16]));
    let f = a.socket_path.parent().unwrap().join("private-key");
    assert_eq!(mode(&f), 0o600);
    let secret = std::fs::read_to_string(&f).unwrap();
    assert!(is_hex64(secret.trim()), "key file is 64 hex characters");
    assert_ne!(
        secret.trim(),
        public,
        "the file holds the secret, not the public key"
    );
    assert_eq!(
        wait_key(&hub, "alice").await,
        public,
        "published after Welcome"
    );
    a.shutdown().await;
    let a = start_daemon(&dir, &hub, "alice@machine-a", PrivateConfig::default()).await;
    assert_eq!(
        op(&a, "keys", json!({})).await.unwrap()["public"],
        json!(public)
    );
    assert_eq!(std::fs::read_to_string(&f).unwrap(), secret);
    assert_eq!(mode(&f), 0o600);
}

#[tokio::test]
async fn a_key_is_stored_under_the_connection_identity_only() {
    let p = setup().await;
    let bob_key = wait_key(&p.hub, "bob").await;
    let mut carol = Raw::connect(p.hub.addr, "carol@machine-c", &["private"]).await;
    assert!(carol.welcome["caps"]
        .as_array()
        .unwrap()
        .contains(&json!("private")));
    let k = hex(SecretKey::generate(&mut OsRng).public_key().as_bytes());
    carol
        .req(json!({"type": "key_publish", "public": k, "user": "bob", "machine": "machine-b"}))
        .await
        .unwrap();
    let c = keys_of(&p.hub, "carol").await;
    assert_eq!(
        c["keys"],
        json!([{"user": "carol", "machine": "machine-c", "public": k}])
    );
    let b = keys_of(&p.hub, "bob").await;
    assert_eq!(b["keys"].as_array().unwrap().len(), 1, "{b}");
    assert_eq!(
        b["keys"][0]["public"],
        json!(bob_key),
        "claimed fields are ignored"
    );
    assert!(carol
        .req(json!({"type": "key_publish", "public": "not-hex"}))
        .await
        .is_err());
}

#[tokio::test]
async fn a_changed_key_refuses_with_both_fingerprints_until_accepted() {
    let p = setup().await;
    let old = wait_key(&p.hub, "bob").await;
    let r = send_priv(&p.a, "sa", json!({"to": "user:bob", "body": "one"}))
        .await
        .unwrap();
    assert!(
        r.contains(&format!(
            "first private message to bob@machine-b; key {}… pinned",
            &old[..16]
        )),
        "{r}"
    );
    assert!(!r.contains("one"), "the reply never echoes the body: {r}");
    let r = send_priv(&p.a, "sa", json!({"to": "user:bob", "body": "two"}))
        .await
        .unwrap();
    assert!(!r.contains("first private message"), "{r}");
    assert_eq!(rows(&p.dir), 2);
    // Another key appears for bob@machine-b (a lying directory, or a rotation).
    let mut bob2 = Raw::connect(p.hub.addr, "bob@machine-b", &["private"]).await;
    let new = hex(SecretKey::generate(&mut OsRng).public_key().as_bytes());
    bob2.req(json!({"type": "key_publish", "public": new}))
        .await
        .unwrap();
    assert_eq!(
        rows(&p.dir),
        0,
        "undelivered items for the old key are dropped"
    );
    let e = send_priv(&p.a, "sa", json!({"to": "user:bob", "body": "three"}))
        .await
        .unwrap_err();
    assert_eq!(
        e,
        format!(
            "the key for bob@machine-b changed (was {}…, now {}…); run \"wormhole keys accept bob@machine-b\" after checking with them",
            &old[..16],
            &new[..16]
        )
    );
    assert_eq!(rows(&p.dir), 0, "nothing was sent");
    let acc = op(&p.a, "keys_accept", json!({"who": "bob@machine-b"}))
        .await
        .unwrap();
    assert_eq!(acc["pinned"], json!(new));
    assert_eq!(
        op(&p.a, "keys", json!({})).await.unwrap()["pins"]["bob@machine-b"],
        json!(new)
    );
    send_priv(&p.a, "sa", json!({"to": "user:bob", "body": "four"}))
        .await
        .unwrap();
    assert_eq!(rows(&p.dir), 1);
    let pins = p.a.socket_path.parent().unwrap().join("private-pins");
    assert_eq!(mode(&pins), 0o600);
}

#[tokio::test]
async fn manual_first_key_refuses_until_accepted() {
    let manual = PrivateConfig {
        first_key: FirstKey::Manual,
        ..PrivateConfig::default()
    };
    let p = setup_with(manual, PrivateConfig::default(), true).await;
    let k = wait_key(&p.hub, "bob").await;
    let e = send_priv(&p.a, "sa", json!({"to": "user:bob", "body": "hi"}))
        .await
        .unwrap_err();
    assert_eq!(
        e,
        format!(
            "no accepted key for bob@machine-b yet (fingerprint {}…); run \"wormhole keys accept bob@machine-b\" after checking it with them",
            &k[..16]
        )
    );
    assert_eq!(rows(&p.dir), 0);
    assert!(op(&p.a, "keys_accept", json!({"who": "bob@machine-z"}))
        .await
        .is_err());
    op(&p.a, "keys_accept", json!({"who": "bob@machine-b"}))
        .await
        .unwrap();
    let r = send_priv(&p.a, "sa", json!({"to": "user:bob", "body": "hi"}))
        .await
        .unwrap();
    assert!(r.starts_with("sent privately (item "), "{r}");
    assert_eq!(rows(&p.dir), 1);
}

// ---------------------------------------------------------------- slice 2: send and store

#[tokio::test]
async fn the_secret_is_nowhere_on_the_hub() {
    let p = setup().await;
    let mut carol = Raw::connect(p.hub.addr, "carol@machine-c", &["team-log"]).await;
    carol.hello("sc", &proj_id()).await;
    let r = send_priv(&p.a, "sa", json!({"to": "user:bob", "body": SECRET}))
        .await
        .unwrap();
    assert!(!r.contains(SECRET), "{r}");
    let seq = item(&r);
    assert_eq!(rows(&p.dir), 1, "the ciphertext row exists");
    assert!(!hub_files_contain(&p.dir, SECRET), "database, WAL or SHM");
    let log = carol.log("sc", json!({})).await.unwrap();
    assert!(!log.to_string().contains(SECRET), "{log}");
    let state = api_state(&p.hub).await;
    assert!(!state.to_string().contains(SECRET));
    assert!(
        state["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "msg.private" && e["seq"] == json!(seq)),
        "the page shows the event's metadata: {state}"
    );
    assert!(!state.to_string().contains("\"ct\""), "{state}");
    read_priv(&p.b, "sb", json!({"id": seq})).await.unwrap();
    assert_eq!(rows(&p.dir), 0, "burned on read");
    assert!(!hub_files_contain(&p.dir, SECRET));
}

#[tokio::test]
async fn a_private_event_reaches_only_the_sender_and_recipient_machines() {
    let p = setup().await;
    let mut carol = Raw::connect(p.hub.addr, "carol@machine-c", &["team-log", "private"]).await;
    let mut alice2 = Raw::connect(p.hub.addr, "alice@machine-a", &["private"]).await;
    let mut bob2 = Raw::connect(p.hub.addr, "bob@machine-b", &["private"]).await;
    // Same user, another machine: not a recipient of a machine-sealed item.
    let mut bobz = Raw::connect(p.hub.addr, "bob@machine-z", &["private"]).await;
    send_priv(&p.a, "sa", json!({"to": "user:bob", "body": "hello"}))
        .await
        .unwrap();
    carol.drain(500).await;
    alice2.drain(100).await;
    bob2.drain(100).await;
    bobz.drain(100).await;
    assert!(!has_private(&carol.frames), "{:?}", carol.frames);
    assert!(!has_private(&bobz.frames), "{:?}", bobz.frames);
    assert!(has_private(&alice2.frames));
    assert!(has_private(&bob2.frames));
    for f in carol.frames.iter().chain(&bob2.frames) {
        assert!(!f.to_string().contains("\"ct\""), "{f}");
    }
    assert!(!has_private(
        &replayed(p.hub.addr, "carol@machine-c", 500).await
    ));
    assert!(has_private(
        &replayed(p.hub.addr, "bob@machine-b", 500).await
    ));
}

#[tokio::test]
async fn sends_that_cannot_be_kept_private_are_refused() {
    let p = setup().await;
    let refuse = |to: &str| json!({"to": to, "body": "x"});
    let only =
        "private messages go to session:<id> or user:<login> only; role: and all are refused";
    assert_eq!(
        send_priv(&p.a, "sa", refuse("role:reviewer"))
            .await
            .unwrap_err(),
        only
    );
    assert_eq!(
        send_priv(&p.a, "sa", refuse("all")).await.unwrap_err(),
        only
    );
    assert_eq!(
        send_priv(&p.a, "sa", refuse("bob")).await.unwrap_err(),
        only
    );
    assert_eq!(
        send_priv(&p.a, "sa", refuse("user:nobdoy"))
            .await
            .unwrap_err(),
        "nobdoy has no machine that accepts private messages; nothing was sent"
    );
    let mut dave = Raw::connect(p.hub.addr, "dave@machine-d", &[]).await;
    dave.hello("sd", &proj_id()).await;
    assert_eq!(
        send_priv(&p.a, "sa", refuse("user:dave"))
            .await
            .unwrap_err(),
        "dave has no machine that accepts private messages; nothing was sent"
    );
    assert_eq!(
        send_priv(&p.a, "sa", refuse("session:sd"))
            .await
            .unwrap_err(),
        "session sd is on a machine that does not accept private messages; nothing was sent"
    );
    assert_eq!(
        send_priv(
            &p.a,
            "sa",
            json!({"to": "user:bob", "body": "x".repeat(4097)})
        )
        .await
        .unwrap_err(),
        "private body too large (max 4096 bytes)"
    );
    assert_eq!(
        send_priv(&p.a, "sa", json!({"to": "user:bob", "body": "   "}))
            .await
            .unwrap_err(),
        "empty message"
    );
    assert_eq!(
        send_priv(
            &p.a,
            "sa",
            json!({"to": "user:bob", "body": "x", "ttl_seconds": 604801})
        )
        .await
        .unwrap_err(),
        "ttl_seconds must be at most 604800 (7 days)"
    );
    let f = p.dir.join("body.txt");
    std::fs::write(&f, "x").unwrap();
    assert_eq!(
        send_priv(
            &p.a,
            "sa",
            json!({"to": "user:bob", "body": "x", "body_file": f})
        )
        .await
        .unwrap_err(),
        "give body or body_file, not both"
    );
    assert_eq!(
        send_priv(&p.a, "sa", json!({"to": "user:bob"}))
            .await
            .unwrap_err(),
        "give body or body_file, not both"
    );
    assert_eq!(rows(&p.dir), 0, "nothing was stored");
}

#[tokio::test]
async fn the_hub_checks_what_it_stores() {
    let p = setup().await;
    let bob = PublicKey::from(<[u8; 32]>::try_from(unhex(&wait_key(&p.hub, "bob").await)).unwrap());
    let carol_sk = SecretKey::generate(&mut OsRng);
    let mut carol = Raw::connect(p.hub.addr, "carol@machine-c", &["private"]).await;
    carol.hello("sc", &proj_id()).await;
    let exp = now_ms() + 3_600_000;
    let ct = seal(
        &carol_sk,
        &bob,
        &header(
            "00112233445566778899aabbccddeeff",
            "carol@machine-c",
            "bob@machine-b",
            exp,
        ),
        "x",
    );
    let req = |to: Value, exp: u64, items: Value| {
        json!({"type": "send_private", "session": "sc", "to": to,
               "id": "00112233445566778899aabbccddeeff", "expires": exp, "burn": true, "items": items})
    };
    let to_bob = json!({"kind": "user", "id": "bob"});
    let one = json!([{"machine": "machine-b", "ct": ct}]);
    assert_eq!(
        carol
            .req(req(to_bob.clone(), exp, one.clone()))
            .await
            .unwrap_err(),
        "publish a key first"
    );
    carol
        .req(json!({"type": "key_publish", "public": hex(carol_sk.public_key().as_bytes())}))
        .await
        .unwrap();
    assert_eq!(
        carol
            .req(req(json!({"kind": "broadcast"}), exp, one.clone()))
            .await
            .unwrap_err(),
        "private messages go to session:<id> or user:<login> only"
    );
    assert_eq!(
        carol
            .req(req(to_bob.clone(), now_ms() + 8 * 86_400_000, one.clone()))
            .await
            .unwrap_err(),
        "expiry must be within 7 days"
    );
    assert_eq!(
        carol
            .req(req(
                to_bob.clone(),
                exp,
                json!([{"machine": "machine-x", "ct": "00"}])
            ))
            .await
            .unwrap_err(),
        "items must be sealed for the recipient's machines"
    );
    let many: Vec<Value> = (0..17)
        .map(|i| json!({"machine": format!("m{i}"), "ct": "00"}))
        .collect();
    assert_eq!(
        carol
            .req(req(to_bob.clone(), exp, json!(many)))
            .await
            .unwrap_err(),
        "a private send needs 1 to 16 machines"
    );
    assert_eq!(
        carol
            .req(req(
                to_bob.clone(),
                exp,
                json!([{"machine": "machine-b", "ct": "ab".repeat(25_700)}])
            ))
            .await
            .unwrap_err(),
        "private ciphertext too large"
    );
    assert_eq!(rows(&p.dir), 0);
    carol.req(req(to_bob, exp, one)).await.unwrap();
    assert_eq!(rows(&p.dir), 1);
}

#[tokio::test]
async fn an_old_hub_never_sees_a_private_frame() {
    let (addr, frames) = fake_hub().await;
    let dir = tmpdir();
    let mut c = daemon_config(
        &dir,
        format!("ws://{addr}/ws"),
        "alice@machine-a",
        &Opts::default(),
    );
    c.private = PrivateConfig::default();
    let a = daemon::start(c).await.unwrap();
    wait_connected(&a).await;
    let repo = make_repo(&dir.join("a/proj"));
    hook(&a, session_start("sa", &repo)).await;
    assert_eq!(
        send_priv(&a, "sa", json!({"to": "user:bob", "body": "x"}))
            .await
            .unwrap_err(),
        NEWER_HUB
    );
    assert_eq!(
        read_priv(&a, "sa", json!({"id": 1})).await.unwrap_err(),
        NEWER_HUB
    );
    assert_eq!(
        op(&a, "keys_accept", json!({"who": "bob@machine-b"}))
            .await
            .unwrap_err(),
        NEWER_HUB
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    let seen = frames.lock().unwrap().clone();
    for f in &seen {
        let v: Value = serde_json::from_str(f).unwrap_or_default();
        let t = v["req"]["type"].as_str().unwrap_or("");
        assert!(
            ![
                "key_publish",
                "keys",
                "send_private",
                "private_fetch",
                "private_ack"
            ]
            .contains(&t),
            "{f}"
        );
    }
    assert!(
        seen.iter().any(|f| f.contains("\"private\"")),
        "the daemon advertises the capability in Resume: {seen:?}"
    );
}

#[tokio::test]
async fn a_row_is_gone_after_its_expiry() {
    let p = setup().await;
    let r = send_priv(
        &p.a,
        "sa",
        json!({"to": "user:bob", "body": "short", "ttl_seconds": 60}),
    )
    .await
    .unwrap();
    let seq = item(&r);
    assert_eq!(rows(&p.dir), 1);
    p.hub.sweep_at(now_ms() + 30_000);
    assert_eq!(rows(&p.dir), 1, "not yet expired");
    p.hub.sweep_at(now_ms() + 61_000);
    assert_eq!(rows(&p.dir), 0);
    assert_eq!(
        read_priv(&p.b, "sb", json!({"id": seq})).await.unwrap_err(),
        format!("item {seq} expired or was already read")
    );
}

#[tokio::test]
async fn the_default_expiry_is_a_day() {
    let p = setup().await;
    let t = now_ms();
    send_priv(&p.a, "sa", json!({"to": "user:bob", "body": "x"}))
        .await
        .unwrap();
    p.hub.sweep_at(t + 23 * 3_600_000);
    assert_eq!(rows(&p.dir), 1);
    p.hub.sweep_at(t + 25 * 3_600_000);
    assert_eq!(rows(&p.dir), 0);
}

#[tokio::test]
async fn a_machine_that_is_not_a_recipient_cannot_fetch_or_acknowledge() {
    let p = setup().await;
    let seq = item(
        &send_priv(&p.a, "sa", json!({"to": "user:bob", "body": SECRET}))
            .await
            .unwrap(),
    );
    let gone = format!("item {seq} expired or was already read");
    let mut carol = Raw::connect(p.hub.addr, "carol@machine-c", &["private"]).await;
    carol.hello("sc", &proj_id()).await;
    let fetch = |s: &str| json!({"type": "private_fetch", "session": s, "seq": seq});
    assert_eq!(carol.req(fetch("sc")).await.unwrap_err(), gone);
    let _ = carol
        .req(json!({"type": "private_ack", "session": "sc", "seq": seq}))
        .await;
    // The sender's machine is not a recipient either.
    let mut alice2 = Raw::connect(p.hub.addr, "alice@machine-a", &["private"]).await;
    assert_eq!(alice2.req(fetch("sa")).await.unwrap_err(), gone);
    let _ = alice2
        .req(json!({"type": "private_ack", "session": "sa", "seq": seq}))
        .await;
    assert_eq!(rows(&p.dir), 1, "nobody else's ack burns it");
    let mut bob2 = Raw::connect(p.hub.addr, "bob@machine-b", &["private"]).await;
    let env = bob2.req(fetch("sb")).await.unwrap();
    assert_eq!(env["from_user"], "alice");
    assert_eq!(env["from_machine"], "machine-a");
    assert!(!env.to_string().contains(SECRET));
}

#[tokio::test]
async fn the_team_log_gets_a_metadata_row_by_default() {
    let p = setup().await;
    let mut carol = Raw::connect(p.hub.addr, "carol@machine-c", &["team-log"]).await;
    carol.hello("sc", &proj_id()).await;
    send_priv(&p.a, "sa", json!({"to": "user:bob", "body": SECRET}))
        .await
        .unwrap();
    let v = carol.log("sc", json!({"kind": "private"})).await.unwrap();
    let e = v["entries"].as_array().unwrap();
    assert_eq!(e.len(), 1, "{v}");
    assert_eq!(e[0]["kind"], "private");
    assert_eq!(e[0]["text"], "");
    assert_eq!(e[0]["from_user"], "alice");
    assert_eq!(e[0]["to"], "user:bob");
    assert!(e[0]["data"].get("ct").is_none(), "{v}");
}

#[tokio::test]
async fn the_metadata_row_can_be_turned_off() {
    let p = setup_with(PrivateConfig::default(), PrivateConfig::default(), false).await;
    let mut carol = Raw::connect(p.hub.addr, "carol@machine-c", &["team-log"]).await;
    carol.hello("sc", &proj_id()).await;
    send_priv(&p.a, "sa", json!({"to": "user:bob", "body": "x"}))
        .await
        .unwrap();
    let v = carol.log("sc", json!({})).await.unwrap();
    assert!(
        v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["kind"] != "private"),
        "{v}"
    );
}

#[tokio::test]
async fn a_send_skips_machines_without_a_key_and_says_so() {
    let p = setup().await;
    let mut bobz = Raw::connect(p.hub.addr, "bob@machine-z", &[]).await;
    bobz.hello("sz", &proj_id()).await;
    let r = send_priv(&p.a, "sa", json!({"to": "user:bob", "body": "x"}))
        .await
        .unwrap();
    assert!(
        r.starts_with(&format!(
            "sent privately (item {}), sealed for 1 of 2 machines: bob@machine-b",
            item(&r)
        )),
        "{r}"
    );
    assert!(r.contains("machine-z has no key and was skipped"), "{r}");
    assert_eq!(rows(&p.dir), 1);
}

// ---------------------------------------------------------------- slice 3: read

#[tokio::test]
async fn neither_notice_nor_push_carries_the_plaintext_and_the_file_out_is_private() {
    let p = setup().await;
    let mut ch = client(&p.b).await;
    ch.call("attach", json!({"session": "sb"})).await.unwrap();
    let r = send_priv(&p.a, "sa", json!({"to": "user:bob", "body": SECRET}))
        .await
        .unwrap();
    let seq = item(&r);
    assert!(
        r.starts_with(&format!(
            "sent privately (item {seq}) to 1 machine(s): bob@machine-b; expires "
        )),
        "{r}"
    );
    let c = wait_ctx(&p.b, "sb", &p.repo_b, |c| c.contains("Private item")).await;
    assert!(!c.contains(SECRET), "{c}");
    assert!(
        c.contains(&format!(
            "Private item {seq} from alice@machine-a (session sa), "
        )),
        "{c}"
    );
    assert!(c.contains("Read it with wormhole_read_private."), "{c}");
    let push = ch.next_push(Duration::from_secs(2)).await.expect("a push");
    assert!(
        push["text"].as_str().unwrap().contains("Private item"),
        "{push}"
    );
    assert!(!push.to_string().contains(SECRET), "{push}");
    // The sender's own session is not told.
    assert!(!gather_ctx(&p.a, "sa", &p.repo_a, 300)
        .await
        .contains("Private item"));

    let out = read_priv(&p.b, "sb", json!({"id": seq})).await.unwrap();
    assert!(!out.contains(SECRET), "{out}");
    let path = out
        .split("saved to ")
        .nth(1)
        .and_then(|s| s.split(" (mode 600").next())
        .unwrap_or_else(|| panic!("no path in {out}"));
    let path = PathBuf::from(path);
    assert!(path.is_absolute(), "{out}");
    assert!(
        path.starts_with(p.b.socket_path.parent().unwrap().join("private")),
        "{out}"
    );
    assert!(
        out.ends_with("Read the file only if you need the value."),
        "{out}"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), SECRET);
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(path.parent().unwrap()), 0o700);
    assert_eq!(
        read_priv(&p.b, "sb", json!({"id": seq})).await.unwrap_err(),
        format!("item {seq} expired or was already read"),
        "burned on the first read"
    );
    // The private tools' own hook payloads are dropped unread.
    let h = hook(
        &p.a,
        post_tool(
            "sa",
            &p.repo_a,
            "mcp__wormhole__wormhole_send_private",
            json!({"to": "user:bob", "body": SECRET}),
            "toolu_p1",
        ),
    )
    .await;
    assert!(!h.to_string().contains(SECRET), "{h}");
    // File-outs do not outlive a daemon restart.
    let cfg_dir = p.dir.clone();
    let hub = p.hub;
    p.b.shutdown().await;
    let _b = start_daemon(&cfg_dir, &hub, "bob@machine-b", PrivateConfig::default()).await;
    assert!(!path.exists(), "deleted at daemon start");
}

#[tokio::test]
async fn without_burn_a_second_read_works_and_inline_returns_the_body() {
    let p = setup().await;
    let seq = item(
        &send_priv(
            &p.a,
            "sa",
            json!({"to": "user:bob", "body": "line one\nline two", "burn": false}),
        )
        .await
        .unwrap(),
    );
    let want = format!("Private item {seq} from alice@machine-a:\nline one\nline two");
    assert_eq!(
        read_priv(&p.b, "sb", json!({"id": seq, "inline": true}))
            .await
            .unwrap(),
        want
    );
    assert_eq!(
        read_priv(&p.b, "sb", json!({"id": seq, "inline": true}))
            .await
            .unwrap(),
        want
    );
    assert_eq!(rows(&p.dir), 1);
}

#[tokio::test]
async fn config_defaults_can_be_changed() {
    let d = PrivateConfig::default();
    assert_eq!(d.first_key, FirstKey::Tofu);
    assert_eq!(d.ttl, Duration::from_secs(86_400));
    assert!(d.burn && d.file_out);
    let keep = PrivateConfig {
        burn: false,
        file_out: false,
        ..PrivateConfig::default()
    };
    let p = setup_with(keep.clone(), keep, true).await;
    let seq = item(
        &send_priv(&p.a, "sa", json!({"to": "user:bob", "body": "kept"}))
            .await
            .unwrap(),
    );
    let want = format!("Private item {seq} from alice@machine-a:\nkept");
    assert_eq!(
        read_priv(&p.b, "sb", json!({"id": seq})).await.unwrap(),
        want,
        "inline by config"
    );
    assert_eq!(
        read_priv(&p.b, "sb", json!({"id": seq})).await.unwrap(),
        want,
        "kept by config"
    );
}

#[tokio::test]
async fn body_file_sends_a_repo_relative_files_content() {
    let p = setup().await;
    std::fs::write(p.repo_a.join("src/secret.txt"), SECRET).unwrap();
    let r = send_priv(
        &p.a,
        "sa",
        json!({"to": "user:bob", "body_file": "src/secret.txt"}),
    )
    .await
    .unwrap();
    assert!(!r.contains(SECRET), "{r}");
    let seq = item(&r);
    assert_eq!(
        read_priv(&p.b, "sb", json!({"id": seq, "inline": true}))
            .await
            .unwrap(),
        format!("Private item {seq} from alice@machine-a:\n{SECRET}")
    );
}

#[tokio::test]
async fn body_file_cannot_reach_outside_the_repository_or_protected_files() {
    let dir = tmpdir();
    let hub = start_hub_priv(&dir, true).await;
    let mut c = daemon_config(
        &dir,
        format!("ws://{}/ws", hub.addr),
        "alice@machine-a",
        &Opts::default(),
    );
    c.protected = vec!["**/.env*".into()];
    let a = daemon::start(c).await.unwrap();
    wait_connected(&a).await;
    let b = start_daemon(&dir, &hub, "bob@machine-b", PrivateConfig::default()).await;
    let repo = make_repo(&dir.join("a/proj"));
    let repo_b = make_repo(&dir.join("b/proj"));
    hook(&a, session_start("sa", &repo)).await;
    hook(&b, session_start("sb", &repo_b)).await;
    wait_key(&hub, "bob").await;
    let outside = dir.join("outside.txt");
    std::fs::write(&outside, SECRET).unwrap();
    std::fs::write(repo.join(".env"), SECRET).unwrap();
    std::fs::write(repo.join("src/.env.local"), SECRET).unwrap();
    std::os::unix::fs::symlink(&outside, repo.join("src/link.txt")).unwrap();
    std::fs::hard_link(&outside, repo.join("src/hard.txt")).unwrap();
    let key = a.socket_path.parent().unwrap().join("private-key");
    std::os::unix::fs::symlink(&key, repo.join("src/key-link")).unwrap();
    std::fs::write(repo.join("src/big.txt"), "x".repeat(4097)).unwrap();
    let fifo = repo.join("src/fifo");
    let cpath = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    // SAFETY: mkfifo with a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
    let send = |f: Value| send_priv(&a, "sa", json!({"to": "user:bob", "body_file": f}));
    let refused = |e: &str, want: &str| assert!(e.contains(want), "{e} should say {want}");
    refused(
        &send(json!(outside)).await.unwrap_err(),
        "relative to the repository",
    );
    refused(
        &send(json!(key)).await.unwrap_err(),
        "relative to the repository",
    );
    refused(
        &send(json!("../outside.txt")).await.unwrap_err(),
        "relative to the repository",
    );
    refused(
        &send(json!("src/../../../outside.txt")).await.unwrap_err(),
        "relative to the repository",
    );
    refused(
        &send(json!("src/link.txt")).await.unwrap_err(),
        "outside the repository",
    );
    refused(
        &send(json!("src/key-link")).await.unwrap_err(),
        "outside the repository",
    );
    refused(&send(json!(".env")).await.unwrap_err(), "protected");
    refused(
        &send(json!("src/.env.local")).await.unwrap_err(),
        "protected",
    );
    refused(
        &send(json!("src/hard.txt")).await.unwrap_err(),
        "body_file has more than one link",
    );
    refused(&send(json!("src")).await.unwrap_err(), "not a regular file");
    let fifo_err = tokio::time::timeout(Duration::from_secs(5), send(json!("src/fifo")))
        .await
        .expect("a FIFO must not block the read")
        .unwrap_err();
    refused(&fifo_err, "not a regular file");
    assert_eq!(
        send(json!("src/big.txt")).await.unwrap_err(),
        "private body too large (max 4096 bytes)"
    );
    // Delegation deny paths apply without any delegation policy configured.
    std::fs::create_dir_all(repo.join("src/secrets")).unwrap();
    std::fs::write(repo.join("src/secrets/token.txt"), SECRET).unwrap();
    std::fs::write(repo.join("src/server.pem"), SECRET).unwrap();
    refused(
        &send(json!("src/secrets/token.txt")).await.unwrap_err(),
        "protected",
    );
    refused(
        &send(json!("src/server.pem")).await.unwrap_err(),
        "protected",
    );
    refused(
        &send(json!("")).await.unwrap_err(),
        "must name a file in the repository",
    );
    refused(
        &send(json!(".")).await.unwrap_err(),
        "must name a file in the repository",
    );
    refused(
        &send(json!("./")).await.unwrap_err(),
        "must name a file in the repository",
    );
    assert_eq!(rows(&dir), 0, "nothing was sent");
    // No repository: body_file is refused outright.
    let norepo = dir.join("plain");
    std::fs::create_dir_all(&norepo).unwrap();
    std::fs::write(norepo.join("f.txt"), "x").unwrap();
    hook(&a, session_start("sn", &norepo)).await;
    refused(
        &send_priv(&a, "sn", json!({"to": "user:bob", "body_file": "f.txt"}))
            .await
            .unwrap_err(),
        "body_file needs a session in a git repository",
    );
}

#[tokio::test]
async fn a_session_target_tells_that_session_and_any_session_on_its_machine_may_read() {
    let p = setup().await;
    hook(&p.b, session_start("sb2", &p.repo_b)).await;
    let seq = item(
        &send_priv(&p.a, "sa", json!({"to": "session:sb", "body": "for sb"}))
            .await
            .unwrap(),
    );
    wait_ctx(&p.b, "sb", &p.repo_b, |c| {
        c.contains(&format!("Private item {seq} "))
    })
    .await;
    assert!(!gather_ctx(&p.b, "sb2", &p.repo_b, 300)
        .await
        .contains("Private item"));
    assert_eq!(
        read_priv(&p.b, "sb2", json!({"id": seq, "inline": true}))
            .await
            .unwrap(),
        format!("Private item {seq} from alice@machine-a:\nfor sb")
    );
}

fn header(id: &str, from: &str, to: &str, expires: u64) -> Value {
    json!({"id": id, "from": from, "to": to, "expires": expires})
}

/// Seal as the spec's wire format says: hex(nonce || SalsaBox(recipient, sender)) of the JSON plaintext.
fn seal(sender: &SecretKey, recipient: &PublicKey, header: &Value, body: &str) -> String {
    let b = SalsaBox::new(recipient, sender);
    let nonce = SalsaBox::generate_nonce(&mut OsRng);
    let pt = json!({"header": header, "body": body}).to_string();
    let ct = b.encrypt(&nonce, pt.as_bytes()).unwrap();
    let mut out = nonce.to_vec();
    out.extend(ct);
    hex(&out)
}

#[tokio::test]
async fn altered_ciphertext_and_mismatched_headers_are_refused() {
    let p = setup().await;
    let bob = PublicKey::from(<[u8; 32]>::try_from(unhex(&wait_key(&p.hub, "bob").await)).unwrap());
    let carol_sk = SecretKey::generate(&mut OsRng);
    let mut carol = Raw::connect(p.hub.addr, "carol@machine-c", &["private"]).await;
    carol
        .req(json!({"type": "key_publish", "public": hex(carol_sk.public_key().as_bytes())}))
        .await
        .unwrap();
    carol.hello("sc", &proj_id()).await;
    let mut n = 0u32;
    let mut send =
        |hdr_id: &str, hdr_from: &str, hdr_to: &str, hdr_exp: Option<u64>, alter: bool| {
            n += 1;
            let id = format!("{n:032x}");
            let exp = now_ms() + 3_600_000;
            let hdr = header(
                if hdr_id.is_empty() { &id } else { hdr_id },
                hdr_from,
                hdr_to,
                hdr_exp.unwrap_or(exp),
            );
            let mut ct = seal(&carol_sk, &bob, &hdr, "carol's words");
            if alter {
                let i = ct.len() - 4;
                let c = if &ct[i..i + 1] == "0" { "1" } else { "0" };
                ct.replace_range(i..i + 1, c);
            }
            json!({"type": "send_private", "session": "sc", "to": {"kind": "user", "id": "bob"},
               "id": id, "expires": exp, "burn": true,
               "items": [{"machine": "machine-b", "ct": ct}]})
        };
    let cases = [
        send("", "carol@machine-c", "bob@machine-b", None, false),
        send("", "carol@machine-c", "bob@machine-b", None, true),
        send("", "alice@machine-a", "bob@machine-b", None, false),
        // Reflected: sealed as if for the sender's own machine.
        send("", "carol@machine-c", "carol@machine-c", None, false),
        send(
            "",
            "carol@machine-c",
            "bob@machine-b",
            Some(now_ms() + 7_200_000),
            false,
        ),
        send(
            "ffffffffffffffffffffffffffffffff",
            "carol@machine-c",
            "bob@machine-b",
            None,
            false,
        ),
    ];
    let mut seqs = vec![];
    for c in cases {
        seqs.push(carol.req(c).await.unwrap()["seq"].as_u64().unwrap());
    }
    let read = |s: u64| read_priv(&p.b, "sb", json!({"id": s, "inline": true}));
    assert_eq!(
        read(seqs[0]).await.unwrap(),
        format!(
            "Private item {} from carol@machine-c:\ncarol's words",
            seqs[0]
        ),
        "a well-formed item opens"
    );
    assert_eq!(
        read(seqs[1]).await.unwrap_err(),
        format!(
            "item {} could not be opened: it was altered or not sealed for this machine",
            seqs[1]
        )
    );
    for s in &seqs[2..] {
        assert_eq!(
            read(*s).await.unwrap_err(),
            format!("item {s}'s sealed header does not match the hub's envelope; refused")
        );
    }
}

/// A hub from before the private lane: its Welcome lists no `private`. Answers every request
/// with an empty success and records every frame.
async fn fake_hub() -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let frames = Arc::new(Mutex::new(Vec::new()));
    let rec = frames.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let rec = rec.clone();
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(s).await else {
                    return;
                };
                let (mut tx, mut rx) = ws.split();
                while let Some(Ok(m)) = rx.next().await {
                    let Message::Text(t) = m else { continue };
                    let t = t.to_string();
                    rec.lock().unwrap().push(t.clone());
                    let v: Value = serde_json::from_str(&t).unwrap_or_default();
                    let out = match v["op"].as_str() {
                        Some("resume") => {
                            json!({"op": "welcome", "user": "alice", "machine": "machine-a",
                                                 "head": 0, "caps": ["team-log"]})
                        }
                        Some("req") => {
                            let data = match v["req"]["type"].as_str() {
                                Some("snapshot") => json!({"sessions": [], "leases": []}),
                                _ => json!({}),
                            };
                            json!({"op": "resp", "id": v["id"], "ok": true, "data": data})
                        }
                        _ => continue,
                    };
                    if tx
                        .send(Message::Text(out.to_string().into()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    (addr, frames)
}

#[tokio::test]
async fn body_file_is_refused_when_the_delegation_policy_cannot_be_loaded() {
    let dir = tmpdir();
    let hub = start_hub_priv(&dir, true).await;
    let policy = grant_policy("scoped-instruction");
    let mut c = daemon_config(
        &dir,
        format!("ws://{}/ws", hub.addr),
        "alice@machine-a",
        &Opts::default(),
    );
    c.delegation_policy = Some(policy.clone());
    let a = daemon::start(c).await.unwrap();
    wait_connected(&a).await;
    let b = start_daemon(&dir, &hub, "bob@machine-b", PrivateConfig::default()).await;
    let repo = make_repo(&dir.join("a/proj"));
    hook(&a, session_start("sa", &repo)).await;
    hook(&b, session_start("sb", &make_repo(&dir.join("b/proj")))).await;
    wait_key(&hub, "bob").await;
    std::fs::write(repo.join("src/note.txt"), "ordinary").unwrap();
    let args = json!({"to": "user:bob", "body_file": "src/note.txt"});
    send_priv(&a, "sa", args.clone()).await.unwrap();
    std::fs::write(&policy, "{ not json").unwrap();
    let e = send_priv(&a, "sa", args).await.unwrap_err();
    assert!(
        e.starts_with("body_file refused: delegation policy: "),
        "{e}"
    );
    assert_eq!(rows(&dir), 1, "only the send before the policy broke");
}

#[tokio::test]
async fn a_policy_cannot_drop_the_default_deny_paths_for_body_file() {
    let dir = tmpdir();
    let hub = start_hub_priv(&dir, true).await;
    for denylist in [
        json!({"enabled": false}),
        json!({"enabled": true, "paths": ["**/only-this"]}),
    ] {
        let policy = dir.join("policy.json");
        std::fs::write(
            &policy,
            json!({"grants": [], "safe_programs": [], "denylist": denylist}).to_string(),
        )
        .unwrap();
        let sub = tmpdir();
        let mut c = daemon_config(
            &sub,
            format!("ws://{}/ws", hub.addr),
            "alice@machine-a",
            &Opts::default(),
        );
        c.delegation_policy = Some(policy);
        let a = daemon::start(c).await.unwrap();
        wait_connected(&a).await;
        let repo = make_repo(&sub.join("a/proj"));
        hook(&a, session_start("sa", &repo)).await;
        std::fs::write(repo.join("src/server.pem"), SECRET).unwrap();
        std::fs::write(repo.join("src/only-this"), SECRET).unwrap();
        let e = send_priv(
            &a,
            "sa",
            json!({"to": "user:alice", "body_file": "src/server.pem"}),
        )
        .await
        .unwrap_err();
        assert!(e.contains("protected"), "{denylist}: {e}");
        if denylist["paths"].is_array() {
            let e = send_priv(
                &a,
                "sa",
                json!({"to": "user:alice", "body_file": "src/only-this"}),
            )
            .await
            .unwrap_err();
            assert!(e.contains("protected"), "the policy adds denials: {e}");
        }
        a.shutdown().await;
    }
}

#[tokio::test]
async fn a_full_size_body_of_escaped_characters_still_fits() {
    let p = setup().await;
    let body = "\u{1}\"\n".repeat(4096 / 3);
    let seq = item(
        &send_priv(&p.a, "sa", json!({"to": "user:bob", "body": body}))
            .await
            .unwrap(),
    );
    assert_eq!(
        read_priv(&p.b, "sb", json!({"id": seq, "inline": true}))
            .await
            .unwrap(),
        format!("Private item {seq} from alice@machine-a:\n{body}")
    );
}

#[tokio::test]
async fn a_sender_key_is_pinned_only_after_its_item_opens() {
    let p = setup().await;
    let bob = PublicKey::from(<[u8; 32]>::try_from(unhex(&wait_key(&p.hub, "bob").await)).unwrap());
    let erin_sk = SecretKey::generate(&mut OsRng);
    let mut erin = Raw::connect(p.hub.addr, "erin@machine-e", &["private"]).await;
    erin.req(json!({"type": "key_publish", "public": hex(erin_sk.public_key().as_bytes())}))
        .await
        .unwrap();
    erin.hello("se", &proj_id()).await;
    let exp = now_ms() + 3_600_000;
    let id = "0123456789abcdef0123456789abcdef";
    // Sealed by another key than the one erin published: it cannot open.
    let other = SecretKey::generate(&mut OsRng);
    let ct = seal(
        &other,
        &bob,
        &header(id, "erin@machine-e", "bob@machine-b", exp),
        "x",
    );
    let seq = erin
        .req(
            json!({"type": "send_private", "session": "se", "to": {"kind": "user", "id": "bob"},
                    "id": id, "expires": exp, "burn": true,
                    "items": [{"machine": "machine-b", "ct": ct}]}),
        )
        .await
        .unwrap()["seq"]
        .as_u64()
        .unwrap();
    assert!(read_priv(&p.b, "sb", json!({"id": seq}))
        .await
        .unwrap_err()
        .contains("could not be opened"));
    let pins = op(&p.b, "keys", json!({})).await.unwrap()["pins"].clone();
    assert!(pins.get("erin@machine-e").is_none(), "{pins}");
}
