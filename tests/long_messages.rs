//! Issue #23: a message up to the send limit is never cut silently. One that fits the hook
//! budget arrives whole; a longer one (after escaping) arrives as its first part plus a
//! daemon-written pointer to the full text, and `wormhole_log full=true` returns it whole.

mod common;

use common::*;
use serde_json::json;
use std::time::Duration;
use wormhole::proto::MAX_BODY;
use wormhole::text::MAX_CONTEXT;

async fn pair() -> Net {
    let n = net(Opts::default()).await;
    hook(&n.a, session_start(SA, &n.repo_a)).await;
    hook(&n.b, session_start(SB, &n.repo_b)).await;
    n
}

/// A body of exactly `MAX_BODY` bytes that starts and ends with a distinct marker.
fn full_body(tag: &str) -> String {
    let head = format!("HEAD-{tag}-");
    let tail = format!("-TAIL-{tag}");
    let b = format!(
        "{head}{}{tail}",
        "x".repeat(MAX_BODY - head.len() - tail.len())
    );
    assert_eq!(b.len(), MAX_BODY);
    b
}

fn closing_tags_intact(c: &str, tag: &str) {
    assert_eq!(
        c.matches(&format!("<{tag} ")).count(),
        c.matches(&format!("</{tag}>")).count(),
        "unbalanced {tag} in: {c}"
    );
}

#[tokio::test]
async fn a_message_at_the_send_limit_arrives_whole_in_hook_push_and_log() {
    let n = pair().await;
    let mut sub = client(&n.b).await;
    sub.call("attach", json!({"session": SB})).await.unwrap();
    let body = full_body("ONE");
    let seq = send(&n.a, SA, &format!("session:{SB}"), &body).await;

    let c = wait_ctx(&n.b, SB, &n.repo_b, |c| c.contains("HEAD-ONE-")).await;
    assert!(c.contains(&body), "body not whole in hook context: {c}");
    assert!(!c.contains("truncated") && !c.contains("shortened"), "{c}");
    assert!(c.chars().count() <= MAX_CONTEXT);
    closing_tags_intact(&c, "wormhole-message");

    let p = sub.next_push(Duration::from_secs(3)).await.expect("push");
    assert!(p["text"].as_str().unwrap().contains(&body), "{p}");

    let full = tool(
        &n.b,
        SB,
        "log",
        json!({"since": seq - 1, "limit": 1, "full": true}),
    )
    .await
    .unwrap();
    assert!(full.contains(&body), "log full=true lost text: {full}");
    assert!(!full.contains("truncated"), "{full}");
}

#[tokio::test]
async fn two_messages_at_the_limit_both_arrive_whole_across_hooks() {
    let n = pair().await;
    let (b1, b2) = (full_body("FIRST"), full_body("SECOND"));
    send(&n.a, SA, &format!("session:{SB}"), &b1).await;
    send(&n.a, SA, &format!("session:{SB}"), &b2).await;
    let all = wait_all(&n.b, SB, &n.repo_b, &["-TAIL-FIRST", "-TAIL-SECOND"]).await;
    assert!(all.contains(&b1) && all.contains(&b2), "{all}");
    assert!(!all.contains("truncated"), "{all}");
}

#[tokio::test]
async fn an_escape_heavy_message_is_shortened_with_a_pointer_that_works() {
    let n = pair().await;
    // 4,096 bytes that escape to about 16,000 characters: more than one hook can carry.
    let body = format!("START {} TAIL-END", "<".repeat(MAX_BODY - 15));
    assert_eq!(body.len(), MAX_BODY);
    let seq = send(&n.a, SA, &format!("session:{SB}"), &body).await;

    let c = wait_ctx(&n.b, SB, &n.repo_b, |c| c.contains("START")).await;
    assert!(c.chars().count() <= MAX_CONTEXT, "{}", c.chars().count());
    closing_tags_intact(&c, "wormhole-message");
    assert!(!c.contains("TAIL-END"), "should have been shortened");
    assert!(c.contains("Message shortened"), "no explicit marker: {c}");
    assert!(c.contains("full=true"), "{c}");
    // The marker's own arguments, followed literally, return the whole text.
    let since = num_after(&c, "since=");
    assert_eq!(since, seq - 1, "{c}");
    assert!(c.contains(&format!("seq {seq}")), "{c}");
    let full = tool(
        &n.b,
        SB,
        "log",
        json!({"since": since, "limit": 1, "full": true}),
    )
    .await
    .unwrap();
    let bl = tag_blocks(&full, "wormhole-log");
    assert_eq!(bl.len(), 1, "{full}");
    assert_eq!(attr_of(&bl[0].0, "seq"), Some(seq.to_string()));
    assert!(full.contains("TAIL-END"), "{full}");
    assert_eq!(full.matches("&lt;").count(), MAX_BODY - 15);
    assert!(!full.contains("truncated"), "{full}");
}

#[tokio::test]
async fn the_default_log_view_names_the_full_text_call_when_it_cuts() {
    let n = pair().await;
    let body = full_body("LOG");
    let seq = send(&n.a, SA, "all", &body).await;
    let out = eventually(5, || async {
        let o = tool(&n.b, SB, "log", json!({})).await.unwrap();
        o.contains("HEAD-LOG-").then_some(o)
    })
    .await;
    assert!(
        !out.contains("-TAIL-LOG"),
        "default view is still bounded: {out}"
    );
    // A daemon line, not a quoted relayed line, says how to get the rest.
    let pointer = out
        .lines()
        .find(|l| l.contains("full=true"))
        .unwrap_or_else(|| panic!("no full=true pointer: {out}"));
    assert!(!pointer.starts_with("> ") && !pointer.starts_with("&gt; "));
    assert_eq!(num_after(pointer, "since="), seq - 1, "{pointer}");

    let full = tool(&n.b, SB, "log", json!({"full": true})).await.unwrap();
    assert!(full.contains(&body), "{full}");
}

#[tokio::test]
async fn an_entry_larger_than_the_answer_is_still_shown_under_full() {
    let o = Opts {
        policy_b: Some(grant_policy("scoped-instruction")),
        ..Opts::default()
    };
    let n = net(o).await;
    hook(&n.a, session_start(SA, &n.repo_a)).await;
    hook(&n.b, session_start(SB, &n.repo_b)).await;
    delegate_tool(
        &n.a,
        SA,
        SB,
        "T-BIG-1",
        "tests",
        "add tests",
        json!({"paths": ["src/a/**"], "result_fields": ["note"]}),
    )
    .await
    .unwrap();
    let notice = wait_ctx(&n.b, SB, &n.repo_b, |c| {
        c.contains(NOTICE) && c.contains("T-BIG-1")
    })
    .await;
    // Summary and fields both escape five-fold: together past the 40,000-character answer.
    let summary = "&".repeat(MAX_BODY);
    let note = "&".repeat(MAX_BODY - 20);
    tool(
        &n.b,
        SB,
        "result",
        json!({"request": request_id(&notice), "status": "done", "summary": summary,
               "fields": {"note": note}}),
    )
    .await
    .unwrap();
    let out = eventually(5, || async {
        let o = tool(
            &n.a,
            SA,
            "log",
            json!({"kind": "result", "task_id": "T-BIG-1", "full": true}),
        )
        .await
        .unwrap();
        (!tag_blocks(&o, "wormhole-log").is_empty()).then_some(o)
    })
    .await;
    assert!(out.chars().count() <= 40_000, "{}", out.chars().count());
    closing_tags_intact(&out, "wormhole-log");
    assert_eq!(tag_blocks(&out, "wormhole-log").len(), 1, "{out}");
}
