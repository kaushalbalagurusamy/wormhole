//! A daemon restart for a self-update keeps undelivered notices (stopgap before ADR 0005's
//! durable hub inboxes), and the local socket names the daemon's build so a session's MCP
//! server can tell it is running an older binary.

mod common;
use common::*;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;
use wormhole::daemon;

const SA: &str = "aaaaaaaa-0000-4000-8000-000000000001";
const SB: &str = "bbbbbbbb-0000-4000-8000-000000000002";

#[tokio::test]
async fn ping_names_the_daemon_build() {
    let n = net(Opts::default()).await;
    let r = client(&n.a).await.call("ping", json!({})).await.unwrap();
    assert_eq!(r["commit"], wormhole::COMMIT, "{r}");
}

#[tokio::test]
async fn undelivered_notices_survive_an_update_restart() {
    let opts = Opts::default();
    let n = net(Opts::default()).await;
    hook(&n.a, session_start(SA, &n.repo_a)).await;
    hook(&n.b, session_start(SB, &n.repo_b)).await;

    // A lease request that is delivered before the restart must not come back after it.
    hook(&n.a, pre_edit(SA, &n.repo_a, "src/lib.rs")).await;
    tool(
        &n.b,
        SB,
        "request_transfer",
        json!({"scope": "src/lib.rs", "reason": "delivered-before-restart"}),
    )
    .await
    .unwrap();
    wait_ctx(&n.a, SA, &n.repo_a, |c| {
        c.contains("delivered-before-restart")
    })
    .await;

    // Three messages that are pushed to the channel but never taken by a hook.
    let mut sub = client(&n.a).await;
    sub.call("attach", json!({"session": SA})).await.unwrap();
    for (to, body) in [
        ("all", "undelivered-broadcast"),
        ("user:alice", "undelivered-to-user"),
        (&format!("session:{SA}") as &str, "undelivered-to-session"),
    ] {
        tool(&n.b, SB, "send", json!({"to": to, "body": body}))
            .await
            .unwrap();
        let p = sub.next_push(Duration::from_secs(3)).await.expect("push");
        assert!(p["text"].as_str().unwrap().contains(body), "{p}");
    }
    drop(sub);

    let snap =
        n.a.socket_path
            .parent()
            .unwrap()
            .join("inbox-snapshot.json");
    n.a.save_snapshot().unwrap();
    let mode = std::fs::metadata(&snap).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "snapshot mode {mode:o}");
    n.a.shutdown().await;

    // The new binary starts with the same arguments.
    let url = format!("ws://{}/ws", n.hub.addr);
    let a2 = daemon::start(daemon_config(&n.dir, url, "alice@machine-a", &opts))
        .await
        .unwrap();
    wait_connected(&a2).await;
    assert!(!snap.exists(), "the snapshot is deleted once loaded");

    let all = gather_ctx(&a2, SA, &n.repo_a, 1500).await;
    for body in [
        "undelivered-broadcast",
        "undelivered-to-user",
        "undelivered-to-session",
    ] {
        assert_eq!(all.matches(body).count(), 1, "{body} once: {all}");
    }
    assert!(!all.contains("delivered-before-restart"), "{all}");

    // A restart that did not come from an update finds no snapshot and starts empty.
    a2.shutdown().await;
    let url = format!("ws://{}/ws", n.hub.addr);
    let a3 = daemon::start(daemon_config(&n.dir, url, "alice@machine-a", &opts))
        .await
        .unwrap();
    wait_connected(&a3).await;
    let again = gather_ctx(&a3, SA, &n.repo_a, 800).await;
    assert!(!again.contains("undelivered-"), "{again}");
}
