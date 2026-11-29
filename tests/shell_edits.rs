//! Issue #25: files a Bash call changes are seen after the call, by a before/after snapshot
//! of the worktree (existence, size, mtime of the paths git status names), and get the same
//! warning and activity an Edit would. Spec: docs/research/2026-11-29-hook-coverage.md §2.
//!
//! The test plays the shell: it changes files between the `PreToolUse(Bash)` and the
//! `PostToolUse(Bash)` bodies. The checkout is a real git repository, since the snapshot
//! asks git which paths to look at.

mod common;

use common::*;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

const SA: &str = "aaaaaaaa-0000-4000-8000-0000000000a5";
const SB: &str = "bbbbbbbb-0000-4000-8000-0000000000b5";
const SC: &str = "cccccccc-0000-4000-8000-0000000000c5";

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("git runs");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A real clone of the shared test repository (same origin as `make_repo`), with three
/// committed files.
fn real_repo(dir: &Path) -> PathBuf {
    std::fs::create_dir_all(dir.join("docs")).unwrap();
    std::fs::create_dir_all(dir.join("src")).unwrap();
    git(dir, &["init", "-q"]);
    git(
        dir,
        &["remote", "add", "origin", "git@example.com:team/proj.git"],
    );
    std::fs::write(dir.join("docs/a.md"), "a\n").unwrap();
    std::fs::write(dir.join("docs/b.md"), "b\n").unwrap();
    std::fs::write(dir.join("src/lib.rs"), "// lib\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-q", "-m", "init"]);
    dir.to_path_buf()
}

fn bash(cmd: &str) -> Value {
    json!({"command": cmd, "description": "test"})
}

/// One Bash call by `session`: the PreToolUse body, then `shell` (the command's effect),
/// then the PostToolUse body. Returns the PostToolUse output.
async fn run(
    d: &wormhole::daemon::DaemonHandle,
    session: &str,
    cwd: &Path,
    id: &str,
    input: Value,
    shell: impl FnOnce(),
) -> Value {
    hook(d, pre_tool(session, cwd, "Bash", input.clone(), id)).await;
    shell();
    hook(d, post_tool(session, cwd, "Bash", input, id)).await
}

/// Net with A in its own checkout and B in a real git clone of the same repository.
async fn setup(opts: Opts) -> (Net, PathBuf) {
    let n = net(opts).await;
    let repo = real_repo(&n.dir.join("b/real"));
    assert_eq!(wormhole::repo::find(&repo).unwrap().id, proj_id());
    hook(&n.a, session_start(SA, &n.repo_a)).await;
    hook(&n.b, session_start(SB, &repo)).await;
    (n, repo)
}

async fn lease_a(n: &Net, scope: &str) {
    tool(&n.a, SA, "lease", json!({"scope": scope}))
        .await
        .unwrap();
}

/// Leases on the hub as (session, repo, scope).
async fn leases(n: &Net) -> Vec<(String, String, String)> {
    api_state(&n.hub).await["leases"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|l| {
            let s = |k: &str| l[k].as_str().unwrap_or("").to_string();
            (s("session"), s("repo"), s("scope"))
        })
        .collect()
}

/// Activity events from `session` as (summary, paths).
async fn activity(n: &Net, session: &str) -> Vec<(String, Vec<String>)> {
    api_state(&n.hub).await["events"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter(|e| e["kind"] == "activity" && e["session"] == session)
        .map(|e| {
            let paths = e["data"]["paths"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|p| p.as_str().unwrap_or("").to_string())
                .collect();
            (
                e["data"]["summary"].as_str().unwrap_or("").to_string(),
                paths,
            )
        })
        .collect()
}

/// Every path in `session`'s shell-edit activity.
async fn shell_paths(n: &Net, session: &str) -> Vec<String> {
    activity(n, session)
        .await
        .into_iter()
        .filter(|(s, _)| s.contains("(shell)"))
        .flat_map(|(_, p)| p)
        .collect()
}

/// Wait until `session`'s shell-edit activity names every path in `want`.
async fn wait_shell(n: &Net, session: &str, want: &[&str]) -> Vec<String> {
    eventually(5, || async {
        let got = shell_paths(n, session).await;
        want.iter()
            .all(|w| got.iter().any(|g| g == w))
            .then_some(got)
    })
    .await
}

/// Give the hub a moment, then return the shell-edit paths (for "nothing was reported").
async fn settled_shell(n: &Net, session: &str) -> Vec<String> {
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    shell_paths(n, session).await
}

fn warning(v: &Value) -> String {
    format!(
        "{} {}",
        ctx(v),
        v["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or("")
    )
}

#[tokio::test]
async fn sed_on_leased_path_warns_after_the_call() {
    let (n, repo) = setup(Opts::default()).await;
    lease_a(&n, "docs/a.md").await;
    let out = run(
        &n.b,
        SB,
        &repo,
        "toolu_s1",
        bash("sed -i s/a/aa/ docs/a.md"),
        || std::fs::write(repo.join("docs/a.md"), "aaaa\n").unwrap(),
    )
    .await;
    let c = ctx(&out);
    assert!(c.contains(SA) && c.contains("docs/a.md"), "{out}");
    assert!(c.contains("while your command ran"), "{c}");
    assert_eq!(decision(&out), None);
    let acts = eventually(5, || async {
        let a = activity(&n, SB).await;
        a.iter()
            .any(|(s, p)| s == "edited docs/a.md (shell)" && p == &vec!["docs/a.md".to_string()])
            .then_some(a)
    })
    .await;
    assert!(!acts.is_empty());
}

#[tokio::test]
async fn shell_edit_on_free_path_takes_a_lease() {
    let (n, repo) = setup(Opts::default()).await;
    let out = run(
        &n.b,
        SB,
        &repo,
        "toolu_s2",
        bash("printf x >> docs/b.md"),
        || std::fs::write(repo.join("docs/b.md"), "b and more\n").unwrap(),
    )
    .await;
    assert!(!ctx(&out).contains("WARNING"), "{out}");
    let ls = eventually(5, || async {
        let ls = leases(&n).await;
        ls.iter()
            .any(|(s, r, scope)| s == SB && *r == proj_id() && scope == "docs/b.md")
            .then_some(ls)
    })
    .await;
    assert!(!ls.is_empty());
    let who = tool(&n.b, SB, "who", json!({})).await.unwrap();
    assert!(who.contains("docs/b.md"), "{who}");
}

#[tokio::test]
async fn new_and_deleted_files_are_reported() {
    let (n, repo) = setup(Opts::default()).await;
    run(&n.b, SB, &repo, "toolu_s2b", bash("make"), || {
        std::fs::write(repo.join("docs/new.md"), "new\n").unwrap();
        std::fs::remove_file(repo.join("docs/b.md")).unwrap();
    })
    .await;
    wait_shell(&n, SB, &["docs/new.md", "docs/b.md"]).await;
}

#[tokio::test]
async fn git_mv_reports_both_paths() {
    let (n, repo) = setup(Opts::default()).await;
    run(
        &n.b,
        SB,
        &repo,
        "toolu_s3",
        bash("git mv docs/b.md docs/c.md"),
        || git(&repo, &["mv", "docs/b.md", "docs/c.md"]),
    )
    .await;
    wait_shell(&n, SB, &["docs/b.md", "docs/c.md"]).await;
}

#[tokio::test]
async fn already_dirty_file_changed_again_is_seen() {
    let (n, repo) = setup(Opts::default()).await;
    std::fs::write(repo.join("src/lib.rs"), "// dirty before\n").unwrap();
    run(
        &n.b,
        SB,
        &repo,
        "toolu_s4",
        bash("sed -i s/x/y/ src/lib.rs"),
        || std::fs::write(repo.join("src/lib.rs"), "// dirty, and changed again\n").unwrap(),
    )
    .await;
    wait_shell(&n, SB, &["src/lib.rs"]).await;
}

#[tokio::test]
async fn unchanged_dirty_file_is_not_reported() {
    let (n, repo) = setup(Opts::default()).await;
    std::fs::write(repo.join("src/lib.rs"), "// dirty before\n").unwrap();
    std::fs::write(repo.join("docs/untracked.md"), "u\n").unwrap();
    run(&n.b, SB, &repo, "toolu_s4b", bash("ls"), || {
        std::fs::write(repo.join("docs/a.md"), "changed a\n").unwrap()
    })
    .await;
    let got = wait_shell(&n, SB, &["docs/a.md"]).await;
    assert!(!got.iter().any(|p| p == "src/lib.rs"), "{got:?}");
    assert!(!got.iter().any(|p| p == "docs/untracked.md"), "{got:?}");
}

#[tokio::test]
async fn shell_edit_does_not_consume_deny_first() {
    let (n, repo) = setup(Opts::default()).await;
    lease_a(&n, "docs/a.md").await;
    run(
        &n.b,
        SB,
        &repo,
        "toolu_s5",
        bash("sed -i s/a/aa/ docs/a.md"),
        || std::fs::write(repo.join("docs/a.md"), "aaaa\n").unwrap(),
    )
    .await;
    // The next Edit of the same path is still checked against A's lease as a first attempt.
    let mut pre = pre_edit(SB, &repo, "docs/a.md");
    pre["tool_use_id"] = json!("toolu_s5_edit");
    let r = hook(&n.b, pre).await;
    let w = warning(&r);
    assert!(w.contains("WARNING") && w.contains(SA), "{r}");
    assert_ne!(decision(&r).as_deref(), Some("allow"));
}

#[tokio::test]
async fn no_snapshot_no_report() {
    let (n, repo) = setup(Opts::default()).await;
    lease_a(&n, "docs/a.md").await;
    std::fs::write(repo.join("docs/a.md"), "changed without a pre hook\n").unwrap();
    let out = hook(
        &n.b,
        post_tool(SB, &repo, "Bash", bash("sed -i x docs/a.md"), "toolu_s6"),
    )
    .await;
    assert!(!ctx(&out).contains("while your command ran"), "{out}");
    assert!(settled_shell(&n, SB).await.is_empty());
}

#[tokio::test]
async fn command_text_never_leaves_the_machine() {
    let (n, repo) = setup(Opts::default()).await;
    lease_a(&n, "docs/a.md").await;
    let cmd = "sed -i s/UNIQUE-CMD-MARKER-7/x/ docs/a.md";
    run(&n.b, SB, &repo, "toolu_s7", bash(cmd), || {
        std::fs::write(repo.join("docs/a.md"), "aaaaaa\n").unwrap()
    })
    .await;
    wait_shell(&n, SB, &["docs/a.md"]).await;
    let state = api_state(&n.hub).await.to_string();
    assert!(!state.contains("UNIQUE-CMD-MARKER-7"), "{state}");
    let log = tool(&n.a, SA, "log", json!({})).await.unwrap_or_default();
    assert!(!log.contains("UNIQUE-CMD-MARKER-7"), "{log}");
}

#[tokio::test]
async fn background_bash_is_not_snapshotted() {
    let (n, repo) = setup(Opts::default()).await;
    let input = json!({"command": "sleep 1; echo x > docs/a.md", "run_in_background": true});
    let out = run(&n.b, SB, &repo, "toolu_s8", input, || {
        std::fs::write(repo.join("docs/a.md"), "from the background\n").unwrap()
    })
    .await;
    assert!(!ctx(&out).contains("while your command ran"), "{out}");
    assert!(settled_shell(&n, SB).await.is_empty());
}

#[tokio::test]
async fn git_add_and_commit_report_no_edits() {
    let (n, repo) = setup(Opts::default()).await;
    lease_a(&n, "docs/a.md").await;
    std::fs::write(repo.join("docs/a.md"), "edited before the call\n").unwrap();
    let out = run(
        &n.b,
        SB,
        &repo,
        "toolu_s9",
        bash("git commit -am wip"),
        || {
            git(&repo, &["add", "docs/a.md"]);
            git(&repo, &["commit", "-q", "-m", "wip"]);
        },
    )
    .await;
    assert!(!ctx(&out).contains("WARNING"), "{out}");
    let acts = eventually(5, || async {
        let a = activity(&n, SB).await;
        a.iter().any(|(s, _)| s == "git commit").then_some(a)
    })
    .await;
    assert!(!acts.iter().any(|(s, _)| s.contains("(shell)")), "{acts:?}");
    let ls = leases(&n).await;
    assert!(!ls.iter().any(|(s, _, _)| s == SB), "{ls:?}");
}

#[tokio::test]
async fn git_reset_soft_reports_no_edits() {
    let (n, repo) = setup(Opts::default()).await;
    std::fs::write(repo.join("docs/a.md"), "second commit\n").unwrap();
    git(&repo, &["commit", "-q", "-am", "second"]);
    run(
        &n.b,
        SB,
        &repo,
        "toolu_s10",
        bash("git reset --soft HEAD~1"),
        || git(&repo, &["reset", "-q", "--soft", "HEAD~1"]),
    )
    .await;
    assert!(settled_shell(&n, SB).await.is_empty());
}

#[tokio::test]
async fn protected_shell_edit_says_it_could_not_be_refused() {
    let (n, repo) = setup(Opts {
        protected: vec!["docs/**".into()],
        ..Opts::default()
    })
    .await;
    lease_a(&n, "docs/a.md").await;
    let out = run(
        &n.b,
        SB,
        &repo,
        "toolu_s11",
        bash("sed -i x docs/a.md"),
        || std::fs::write(repo.join("docs/a.md"), "protected change\n").unwrap(),
    )
    .await;
    let c = ctx(&out);
    assert!(c.contains(SA) && c.contains("protected"), "{c}");
    // PostToolUse cannot refuse anything.
    assert_eq!(decision(&out), None);
    wait_shell(&n, SB, &["docs/a.md"]).await;
}

#[tokio::test]
async fn another_sessions_edit_during_the_call_is_not_reported() {
    let (n, repo) = setup(Opts::default()).await;
    hook(&n.b, session_start(SC, &repo)).await;
    hook(
        &n.b,
        pre_tool(SB, &repo, "Bash", bash("cargo build"), "toolu_s12"),
    )
    .await;
    // SC edits docs/b.md with the Edit tool while SB's command runs; SB changes docs/a.md.
    hook(&n.b, pre_edit(SC, &repo, "docs/b.md")).await;
    std::fs::write(repo.join("docs/b.md"), "edited by C\n").unwrap();
    hook(&n.b, post_edit(SC, &repo, "docs/b.md")).await;
    std::fs::write(repo.join("docs/a.md"), "changed by B's command\n").unwrap();
    hook(
        &n.b,
        post_tool(SB, &repo, "Bash", bash("cargo build"), "toolu_s12"),
    )
    .await;
    let got = wait_shell(&n, SB, &["docs/a.md"]).await;
    assert!(!got.iter().any(|p| p == "docs/b.md"), "{got:?}");
}

#[tokio::test]
async fn a_body_that_cannot_be_read_refuses_the_tool_call() {
    let (n, _) = setup(Opts::default()).await;
    let auth = format!("Bearer {}", n.b.hook_token);
    let (status, _, body) = http(
        n.b.http_addr,
        "POST",
        "/hook",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &auth),
        ],
        "{\"hook_event_name\": \"PreToolUse\", \"tool_name\": \"Bash\", ",
    )
    .await;
    assert_eq!(status, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(decision(&v).as_deref(), Some("deny"), "{v}");
    let reason = v["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap();
    assert!(reason.contains("tool call was refused"), "{reason}");
}
