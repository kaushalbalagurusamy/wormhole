//! Issue #3: which session records are live (heartbeated and announced) and which are pruned.
//! Included from state.rs as a child module.

use super::*;
use crate::proto::Event;
use std::time::Duration;

fn ago(secs: u64) -> Instant {
    Instant::now()
        .checked_sub(Duration::from_secs(secs))
        .unwrap()
}

fn msg_to(seq: u64, session: &str) -> Event {
    Event {
        seq,
        ts: crate::proto::now_ms(),
        kind: "msg".into(),
        user: "alice".into(),
        machine: "machine-a".into(),
        session: "sender".into(),
        data: json!({"to": {"kind": "session", "id": session}, "body": "hello"}),
    }
}

#[test]
fn a_record_made_by_an_inbound_message_is_not_live_until_the_session_is_seen() {
    let mut st = State::default();
    st.apply(&msg_to(1, "ghost"));
    assert_eq!(
        st.sessions["ghost"].inbox.len(),
        1,
        "the message is still held"
    );
    assert!(!st.live_ids().contains(&"ghost".to_string()));
    st.sess("ghost").touch();
    assert!(st.live_ids().contains(&"ghost".to_string()));
}

#[test]
fn live_means_seen_recently_or_attached() {
    let mut st = State::default();
    st.sess("recent").touch();
    st.sess("idle").touch();
    st.sess("idle").last_active = ago(2 * 3600);
    let (tx, _rx) = mpsc::unbounded_channel();
    st.sess("attached").touch();
    st.sess("attached").last_active = ago(2 * 3600);
    st.sess("attached").subs.push(tx);
    let live = st.live_ids();
    assert!(live.contains(&"recent".to_string()));
    assert!(live.contains(&"attached".to_string()));
    assert!(!live.contains(&"idle".to_string()));
}

#[test]
fn prune_drops_long_idle_unattached_records_only() {
    let mut st = State::default();
    st.sess("old").touch();
    st.sess("old").last_active = ago(5 * 3600);
    st.sess("ghost-old").last_active = ago(5 * 3600);
    st.sess("young").touch();
    st.sess("young").last_active = ago(3600);
    let (tx, rx) = mpsc::unbounded_channel();
    st.sess("old-attached").touch();
    st.sess("old-attached").last_active = ago(5 * 3600);
    st.sess("old-attached").subs.push(tx);
    let (tx2, rx2) = mpsc::unbounded_channel::<Value>();
    drop(rx2);
    st.sess("old-closed-sub").last_active = ago(5 * 3600);
    st.sess("old-closed-sub").subs.push(tx2);
    st.prune_stale(Duration::from_secs(4 * 3600));
    let mut left: Vec<&String> = st.sessions.keys().collect();
    left.sort();
    assert_eq!(left, ["old-attached", "young"]);
    drop(rx);
}

#[test]
fn prune_keeps_a_record_still_holding_an_undelivered_message() {
    let mut st = State::default();
    st.apply(&msg_to(1, "away"));
    st.sess("away").last_active = ago(5 * 3600);
    st.apply(&msg_to(2, "long-gone"));
    st.sess("long-gone").last_active = ago(5 * 3600);
    // Older than the cursor hold window: no longer worth keeping.
    st.sess("long-gone").inbox[0].ts = crate::proto::now_ms() - 25 * 3600 * 1000;
    st.prune_stale(Duration::from_secs(4 * 3600));
    assert!(st.sessions.contains_key("away"));
    assert!(!st.sessions.contains_key("long-gone"));
}
