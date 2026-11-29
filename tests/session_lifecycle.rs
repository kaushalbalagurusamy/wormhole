//! Issues #2 and #3: a holder is told when a presence timeout releases its lease, and a
//! session record the daemon only holds for an inbound notice is never announced as present.

mod common;

use common::*;
use serde_json::{json, Value};
use wormhole::daemon;

const SL: &str = "11111111-0000-4000-8000-0000000000a1";

fn listed(state: &Value, session: &str) -> bool {
    state["sessions"]
        .as_array()
        .is_some_and(|a| a.iter().any(|s| s["session"] == session))
}

#[tokio::test]
async fn a_presence_timeout_that_releases_an_explicit_lease_is_reported_to_its_holder() {
    let n = net(Opts::default()).await;
    hook(&n.a, session_start(SA, &n.repo_a)).await;
    hook(&n.b, session_start(SB, &n.repo_b)).await;
    tool(
        &n.a,
        SA,
        "lease",
        json!({"scope": "area:auth", "ttl_seconds": 3600}),
    )
    .await
    .unwrap();
    // Past the 120 s presence timeout, well before the lease's own expiry.
    n.hub.sweep_at(wormhole::proto::now_ms() + 125_000);
    let c = wait_ctx(&n.a, SA, &n.repo_a, |c| c.contains("area:auth")).await;
    assert!(c.contains("timed out"), "{c}");
    assert!(
        !c.contains("expired at"),
        "reported as expiry, not as the timeout: {c}"
    );
    // Reported once.
    let again = gather_ctx(&n.a, SA, &n.repo_a, 300).await;
    assert!(!again.contains("area:auth"), "{again}");
}

#[tokio::test]
async fn a_lease_the_holder_released_itself_is_not_reported() {
    let n = net(Opts::default()).await;
    hook(&n.a, session_start(SA, &n.repo_a)).await;
    tool(
        &n.a,
        SA,
        "lease",
        json!({"scope": "area:billing", "ttl_seconds": 3600}),
    )
    .await
    .unwrap();
    tool(&n.a, SA, "release", json!({"scope": "area:billing"}))
        .await
        .unwrap();
    let c = gather_ctx(&n.a, SA, &n.repo_a, 400).await;
    assert!(!c.contains("area:billing"), "{c}");
}

#[tokio::test]
async fn a_record_made_only_by_an_inbound_message_is_not_announced_on_reconnect() {
    let Net {
        hub,
        a,
        b,
        repo_a,
        repo_b,
        dir,
    } = net(Opts::default()).await;
    hook(&a, session_start(SA, &repo_a)).await;
    hook(&b, session_start(SB, &repo_b)).await;
    // B's daemon restarts and forgets its sessions; SB never comes back (it crashed).
    b.shutdown().await;
    let url = format!("ws://{}/ws", hub.addr);
    let b = daemon::start(daemon_config(&dir, url, "bob@machine-b", &Opts::default()))
        .await
        .unwrap();
    wait_connected(&b).await;
    // A message to SB makes B's daemon hold a record for it; a live session is the control.
    send(&a, SA, &format!("session:{SB}"), "held-for-sb").await;
    hook(&b, session_start(SL, &repo_b)).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    // The hub restarts on the same address and database: presence starts empty.
    let addr = hub.addr;
    hub.shutdown().await;
    let hub2 = wormhole::hub::start(wormhole::hub::HubConfig {
        listen: addr,
        db: dir.join("hub.sqlite"),
        identity: wormhole::hub::identity::IdentityConfig::Static,
        hostnames: vec![],
        allow_users: vec![],
        tls: None,
        log_max_entries: wormhole::hub::DEFAULT_LOG_MAX_ENTRIES,
        log_max_age_secs: wormhole::hub::DEFAULT_LOG_MAX_AGE_SECS,
        target_file: None,
    })
    .await
    .unwrap();
    eventually(10, || async { (b.connects() >= 2).then_some(()) }).await;
    let st = eventually(5, || async {
        let s = api_state(&hub2).await;
        listed(&s, SL).then_some(s)
    })
    .await;
    assert!(!listed(&st, SB), "a crashed session was announced: {st}");

    // The held message is still delivered if the session does come back.
    let c = wait_all(&b, SB, &repo_b, &["held-for-sb"]).await;
    assert_eq!(c.matches("held-for-sb").count(), 1, "{c}");
    let _ = a;
}
