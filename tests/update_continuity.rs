//! The local socket names the daemon's build, so a session's MCP server can tell it is
//! running an older binary.

mod common;
use common::*;
use serde_json::json;

#[tokio::test]
async fn ping_names_the_daemon_build() {
    let n = net(Opts::default()).await;
    let r = client(&n.a).await.call("ping", json!({})).await.unwrap();
    assert_eq!(r["commit"], wormhole::COMMIT, "{r}");
}

