//! Issue #1: the lease-conflict warning must reach the model before the edit. The first
//! conflicting attempt per (session, path, holder's token) is denied with the warning as the
//! reason; a retry goes ahead with the warning as context; a new holder warns afresh.

mod common;

use common::*;
use serde_json::json;

async fn world() -> (Net, &'static str) {
    const SB2: &str = "bbbbbbbb-0000-4000-8000-0000000000b2";
    let n = net(Opts::default()).await;
    hook(&n.a, session_start(SA, &n.repo_a)).await;
    hook(&n.b, session_start(SB, &n.repo_b)).await;
    hook(&n.b, session_start(SB2, &n.repo_b)).await;
    (n, SB2)
}

fn is_deny(v: &serde_json::Value) -> bool {
    decision(v).as_deref() == Some("deny")
}

#[tokio::test]
async fn denied_once_per_session_and_path_then_retries_go_ahead() {
    let (n, sb2) = world().await;
    assert_eq!(
        decision(&hook(&n.a, pre_edit(SA, &n.repo_a, "src/lib.rs")).await),
        None
    );

    let r = hook(&n.b, pre_edit(SB, &n.repo_b, "src/lib.rs")).await;
    assert!(is_deny(&r), "{r}");
    let why = warned(&r);
    assert!(
        why.contains("WARNING") && why.contains(SA) && why.contains("src/lib.rs"),
        "{why}"
    );
    // The reason says a retry will go ahead, so the agent is not stuck.
    assert!(why.to_lowercase().contains("again"), "{why}");

    for _ in 0..2 {
        let r = hook(&n.b, pre_edit(SB, &n.repo_b, "src/lib.rs")).await;
        assert_eq!(decision(&r), None, "{r}");
        assert!(ctx(&r).contains("WARNING"), "{r}");
    }
    // Another session on the same machine is told before its own first edit.
    assert!(is_deny(
        &hook(&n.b, pre_edit(sb2, &n.repo_b, "src/lib.rs")).await
    ));
    // Never an allow outside a delegation contract.
    let r = hook(&n.b, pre_edit(sb2, &n.repo_b, "src/lib.rs")).await;
    assert_eq!(decision(&r), None, "{r}");
}

#[tokio::test]
async fn each_path_under_one_lease_is_denied_once() {
    let (n, _) = world().await;
    tool(&n.a, SA, "lease", json!({"scope": "src/"}))
        .await
        .unwrap();
    assert!(is_deny(
        &hook(&n.b, pre_edit(SB, &n.repo_b, "src/x.rs")).await
    ));
    assert!(is_deny(
        &hook(&n.b, pre_edit(SB, &n.repo_b, "src/y.rs")).await
    ));
    assert_eq!(
        decision(&hook(&n.b, pre_edit(SB, &n.repo_b, "src/x.rs")).await),
        None
    );
}

#[tokio::test]
async fn a_new_holder_token_warns_afresh() {
    let (n, _) = world().await;
    hook(&n.a, pre_edit(SA, &n.repo_a, "src/lib.rs")).await;
    assert!(is_deny(
        &hook(&n.b, pre_edit(SB, &n.repo_b, "src/lib.rs")).await
    ));
    assert_eq!(
        decision(&hook(&n.b, pre_edit(SB, &n.repo_b, "src/lib.rs")).await),
        None
    );
    // The holder lets go and takes the path again: a new grant, so a new token.
    tool(&n.a, SA, "release", json!({"scope": "src/lib.rs"}))
        .await
        .unwrap();
    assert_eq!(
        decision(&hook(&n.a, pre_edit(SA, &n.repo_a, "src/lib.rs")).await),
        None
    );
    let r = hook(&n.b, pre_edit(SB, &n.repo_b, "src/lib.rs")).await;
    assert!(is_deny(&r), "{r}");
}

#[tokio::test]
async fn a_free_path_or_ones_own_lease_is_never_denied() {
    let (n, _) = world().await;
    for _ in 0..2 {
        let r = hook(&n.a, pre_edit(SA, &n.repo_a, "src/free.rs")).await;
        assert_eq!(decision(&r), None, "{r}");
        assert_eq!(ctx(&r), "", "{r}");
    }
}
