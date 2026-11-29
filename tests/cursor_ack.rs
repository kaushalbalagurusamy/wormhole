//! Daemons report how far they have read on a timer, not once per event (issue #4); the
//! hub's stored cursor still catches up with a burst of events.

mod common;
use common::*;

fn cursor(n: &Net, key: &str) -> Option<u64> {
    let db = rusqlite::Connection::open(n.dir.join("hub.sqlite")).ok()?;
    db.query_row("SELECT seq FROM cursors WHERE key = ?1", [key], |r| {
        r.get::<_, i64>(0)
    })
    .ok()
    .map(|s| s as u64)
}

#[tokio::test(flavor = "multi_thread")]
async fn cursor_catches_up_after_a_burst() {
    let n = net(Opts::default()).await;
    let mut c = Raw::connect(n.hub.addr, "carol@machine-c", &[]).await;
    c.hello("sc", &proj_id()).await;
    let mut last = 0;
    for i in 0..20 {
        last = c.send_all("sc", &format!("burst {i}")).await;
    }
    eventually(5, || async {
        (cursor(&n, "bob@machine-b") >= Some(last)).then_some(())
    })
    .await;
}
