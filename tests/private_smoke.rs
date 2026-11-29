//! End-to-end smoke test of the private lane through two daemons and the hub (ADR 0006).

mod common;
use common::*;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;

const SA: &str = "aaaaaaaa-0000-4000-8000-00000000000a";
const SB: &str = "bbbbbbbb-0000-4000-8000-00000000000b";

fn holds(bytes: &[u8], needle: &str) -> bool {
    bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_private_item_is_sealed_stored_as_ciphertext_and_read_once() {
    let n = net(Opts::default()).await;
    hook(&n.a, session_start(SA, &n.repo_a)).await;
    hook(&n.b, session_start(SB, &n.repo_b)).await;
    let secret = "s3cret-marker-7731";
    let r = tool(
        &n.a,
        SA,
        "send_private",
        json!({"to": format!("session:{SB}"), "body": secret}),
    )
    .await
    .unwrap();
    assert!(r.starts_with("sent privately (item "), "{r}");
    assert!(
        r.contains("to 1 machine(s): bob@machine-b; expires "),
        "{r}"
    );
    assert!(
        r.contains("first private message to bob@machine-b; key "),
        "{r}"
    );
    assert!(!r.contains(secret));
    let seq = num_after(&r, "(item ");

    let c = wait_ctx(&n.b, SB, &n.repo_b, |c| c.contains("Private item")).await;
    assert!(
        c.contains(&format!(
            "Private item {seq} from alice@machine-a (session {SA}), "
        )),
        "{c}"
    );
    assert!(!c.contains(secret));
    for ext in ["", "-wal", "-shm"] {
        if let Ok(b) = std::fs::read(n.dir.join(format!("hub.sqlite{ext}"))) {
            assert!(!holds(&b, secret), "secret in hub.sqlite{ext}");
        }
    }
    assert!(!api_state(&n.hub).await.to_string().contains(secret));

    let r = tool(&n.b, SB, "read_private", json!({"id": seq}))
        .await
        .unwrap();
    let path = r
        .split("saved to ")
        .nth(1)
        .and_then(|x| x.split(" (mode 600").next())
        .unwrap_or_else(|| panic!("{r}"));
    assert_eq!(std::fs::read_to_string(path).unwrap(), secret);
    let mode = std::fs::metadata(path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let e = tool(&n.b, SB, "read_private", json!({"id": seq}))
        .await
        .unwrap_err();
    assert_eq!(e, format!("item {seq} expired or was already read"));

    // A kept item from a file reads twice inline; the sender's machine cannot read it.
    std::fs::write(n.repo_a.join("note.txt"), "from-file-99").unwrap();
    let r = tool(
        &n.a,
        SA,
        "send_private",
        json!({"to": "user:bob", "body_file": "note.txt", "burn": false}),
    )
    .await
    .unwrap();
    let seq = num_after(&r, "(item ");
    for _ in 0..2 {
        let r = tool(&n.b, SB, "read_private", json!({"id": seq, "inline": true}))
            .await
            .unwrap();
        assert_eq!(
            r,
            format!("Private item {seq} from alice@machine-a:\nfrom-file-99")
        );
    }
    let e = tool(&n.a, SA, "read_private", json!({"id": seq}))
        .await
        .unwrap_err();
    assert_eq!(e, format!("item {seq} expired or was already read"));
    let e = tool(&n.a, SA, "send_private", json!({"to": "all", "body": "x"}))
        .await
        .unwrap_err();
    assert!(e.contains("role: and all are refused"), "{e}");

    let keys = client(&n.a).await.call("keys", json!({})).await.unwrap();
    assert!(keys["pins"]["bob@machine-b"].is_string(), "{keys}");
    let who = tool(&n.a, SA, "who", json!({})).await.unwrap();
    assert!(who.contains("bob@machine-b (private)"), "{who}");
}
