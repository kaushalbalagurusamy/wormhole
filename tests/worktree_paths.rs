//! Issue #24: an edit is resolved against the repository its file lives in, not only the
//! session's starting checkout, so edits into another worktree of the same repository are
//! lease-checked under the worktree-relative path. Spec: docs/research/2026-11-29-hook-coverage.md §1.
//!
//! Linked worktrees are made by hand (a `.git` file, `gitdir`, `commondir`), as the repo code
//! reads `.git` directly and never runs git. Assertions hold with or without the deny-first
//! change for #1: a warning may arrive as `additionalContext` or as a deny reason.

mod common;

use common::*;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const SA: &str = "aaaaaaaa-0000-4000-8000-0000000000a1";
const SB: &str = "bbbbbbbb-0000-4000-8000-0000000000b2";

/// A linked worktree of the checkout `main` at `wt`, named `name`, the way `git worktree add`
/// lays it out.
fn add_worktree(main: &Path, wt: &Path, name: &str) -> PathBuf {
    let admin = main.join(".git/worktrees").join(name);
    std::fs::create_dir_all(&admin).unwrap();
    std::fs::write(admin.join("commondir"), "../..\n").unwrap();
    std::fs::write(admin.join("HEAD"), format!("ref: refs/heads/{name}\n")).unwrap();
    std::fs::write(
        admin.join("gitdir"),
        format!("{}\n", wt.join(".git").display()),
    )
    .unwrap();
    std::fs::create_dir_all(wt.join("src")).unwrap();
    std::fs::create_dir_all(wt.join("secrets")).unwrap();
    std::fs::write(wt.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
    wt.to_path_buf()
}

/// A checkout with no origin: its id is `local:<dir name>`.
fn make_local_repo(dir: &Path) -> PathBuf {
    std::fs::create_dir_all(dir.join(".git")).unwrap();
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    std::fs::write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    dir.to_path_buf()
}

fn edit(session: &str, cwd: &Path, abs: &Path) -> Value {
    let mut v = base("PreToolUse", session, cwd);
    v["tool_name"] = json!("Edit");
    v["tool_input"] = json!({"file_path": abs, "old_string": "a", "new_string": "b"});
    v["tool_use_id"] = json!("toolu_wt_pre");
    v
}

fn edited(session: &str, cwd: &Path, abs: &Path) -> Value {
    post(
        session,
        cwd,
        "Edit",
        json!({"file_path": abs, "old_string": "a", "new_string": "b"}),
    )
}

/// The warning text, wherever the hook put it (context, or a deny reason).
fn warning(v: &Value) -> String {
    format!(
        "{} {}",
        ctx(v),
        v["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or("")
    )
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

/// A holds `scope` in the shared repository; B is started in its own checkout.
async fn held_by_a(opts: Opts, scope: &str) -> Net {
    let n = net(opts).await;
    hook(&n.a, session_start(SA, &n.repo_a)).await;
    hook(&n.b, session_start(SB, &n.repo_b)).await;
    tool(&n.a, SA, "lease", json!({"scope": scope}))
        .await
        .unwrap();
    n
}

#[tokio::test]
async fn sibling_worktree_edit_is_lease_checked() {
    let n = held_by_a(Opts::default(), "src/lib.rs").await;
    let wt = add_worktree(&n.repo_b, &n.dir.join("b/proj-feature"), "feature");
    let file = wt.join("src/lib.rs");

    let first = hook(&n.b, edit(SB, &n.repo_b, &file)).await;
    let w = warning(&first);
    assert!(w.contains("WARNING") && w.contains(SA), "{first}");
    assert!(w.contains("src/lib.rs"), "{w}");
    assert_ne!(decision(&first).as_deref(), Some("allow"));

    let retry = hook(&n.b, edit(SB, &n.repo_b, &file)).await;
    assert!(warning(&retry).contains(SA), "{retry}");
    assert_ne!(decision(&retry).as_deref(), Some("allow"));

    hook(&n.b, edited(SB, &n.repo_b, &file)).await;
    let acts = eventually(5, || async {
        let a = activity(&n, SB).await;
        a.iter()
            .any(|(s, p)| s == "edited src/lib.rs" && p == &vec!["src/lib.rs".to_string()])
            .then_some(a)
    })
    .await;
    assert!(!acts.is_empty());
}

#[tokio::test]
async fn nested_worktree_edit_uses_worktree_relative_path() {
    let n = held_by_a(Opts::default(), "src/lib.rs").await;
    let wt = add_worktree(&n.repo_b, &n.repo_b.join(".worktrees/f"), "f");
    let file = wt.join("src/lib.rs");

    let r = hook(&n.b, edit(SB, &n.repo_b, &file)).await;
    assert!(warning(&r).contains(SA), "{r}");

    // A free path in the nested worktree is leased under its worktree-relative scope, and
    // under its session-root spelling too (the root spelling is always checked).
    let free = wt.join("src/free.rs");
    let r = hook(&n.b, edit(SB, &n.repo_b, &free)).await;
    assert_eq!(warning(&r).trim(), "", "{r}");
    let ls = leases(&n).await;
    assert!(
        ls.iter()
            .any(|(s, _, scope)| s == SB && scope == "src/free.rs"),
        "{ls:?}"
    );
    assert!(
        ls.iter()
            .any(|(s, _, scope)| s == SB && scope == ".worktrees/f/src/free.rs"),
        "{ls:?}"
    );
}

#[tokio::test]
async fn protected_path_in_sibling_worktree_is_refused() {
    let opts = Opts {
        protected: vec!["secrets/**".into()],
        ..Opts::default()
    };
    let n = held_by_a(opts, "secrets/k").await;
    let wt = add_worktree(&n.repo_b, &n.dir.join("b/proj-sec"), "sec");
    let r = hook(&n.b, edit(SB, &n.repo_b, &wt.join("secrets/k"))).await;
    assert_eq!(decision(&r).as_deref(), Some("deny"), "{r}");
    assert!(warning(&r).contains(SA), "{r}");
}

#[tokio::test]
async fn edit_in_unrelated_repo_gets_a_notice() {
    let n = held_by_a(Opts::default(), "src/lib.rs").await;
    let other = make_other_repo(&n.dir.join("b/other"));
    let r = hook(&n.b, edit(SB, &n.repo_b, &other.join("src/lib.rs"))).await;
    assert!(ctx(&r).contains("not lease-checked"), "{r}");
    assert_eq!(decision(&r), None, "{r}");
    let ls = leases(&n).await;
    assert!(!ls.iter().any(|(s, _, _)| s == SB), "{ls:?}");
}

#[tokio::test]
async fn dotdot_path_outside_the_repo_gets_a_notice() {
    let n = held_by_a(Opts::default(), "src/lib.rs").await;
    let r = hook(&n.b, edit(SB, &n.repo_b, Path::new("../../outside.txt"))).await;
    assert!(ctx(&r).contains("not lease-checked"), "{r}");
    assert_eq!(decision(&r), None, "{r}");
}

#[tokio::test]
async fn bypass_does_not_extend_to_sibling_worktree() {
    let policy = tmpdir().join("policy.json");
    std::fs::write(
        &policy,
        json!({"grants": [{
            "from": ["alice@machine-a"], "repos": [proj_id()], "task_ids": ["FB-*"],
            "level": "full-bypass", "paths": ["src/**"], "kinds": ["any"],
        }], "safe_programs": ["ls"]})
        .to_string(),
    )
    .unwrap();
    let n = net(Opts {
        policy_b: Some(policy),
        ..Opts::default()
    })
    .await;
    hook(&n.a, session_start(SA, &n.repo_a)).await;
    hook(&n.b, session_start(SB, &n.repo_b)).await;
    delegate_tool(
        &n.a,
        SA,
        SB,
        "FB-wt",
        "any",
        "work",
        json!({"exit": "done"}),
    )
    .await
    .unwrap();
    wait_all(
        &n.b,
        SB,
        &n.repo_b,
        &["[wormhole delegation] request", "FB-wt"],
    )
    .await;
    // Inside the session's own checkout the contract answers allow.
    let own = hook(&n.b, edit(SB, &n.repo_b, &n.repo_b.join("src/own.rs"))).await;
    assert_eq!(decision(&own).as_deref(), Some("allow"), "{own}");
    // A sibling worktree of the same repository is lease-checked but not allowed.
    let wt = add_worktree(&n.repo_b, &n.dir.join("b/proj-del"), "del");
    let r = hook(&n.b, edit(SB, &n.repo_b, &wt.join("src/x.rs"))).await;
    assert_ne!(decision(&r).as_deref(), Some("allow"), "{r}");
}

#[tokio::test]
async fn local_repo_without_origin_sibling_gets_notice() {
    let n = net(Opts::default()).await;
    let main = make_local_repo(&n.dir.join("b/loc"));
    let wt = add_worktree(&main, &n.dir.join("b/loc-feature"), "feature");
    hook(&n.b, session_start(SB, &main)).await;
    let r = hook(&n.b, edit(SB, &main, &wt.join("src/lib.rs"))).await;
    assert!(ctx(&r).contains("not lease-checked"), "{r}");
    assert_eq!(decision(&r), None);
    let ls = leases(&n).await;
    assert!(!ls.iter().any(|(s, _, _)| s == SB), "{ls:?}");
}

#[tokio::test]
async fn local_repo_without_origin_nested_keeps_todays_path() {
    let n = net(Opts::default()).await;
    let main = make_local_repo(&n.dir.join("b/loc2"));
    let wt = add_worktree(&main, &main.join(".worktrees/f"), "f");
    hook(&n.b, session_start(SB, &main)).await;
    let r = hook(&n.b, edit(SB, &main, &wt.join("src/lib.rs"))).await;
    assert_eq!(decision(&r), None, "{r}");
    let ls = leases(&n).await;
    assert!(
        ls.iter()
            .any(|(s, _, scope)| s == SB && scope == ".worktrees/f/src/lib.rs"),
        "{ls:?}"
    );
}

#[tokio::test]
async fn submodule_edit_keeps_todays_path() {
    let n = held_by_a(Opts::default(), "vendor/sub/src/lib.rs").await;
    // A submodule: its own `.git` with a different origin, under the session root.
    let sub = make_other_repo(&n.repo_b.join("vendor/sub"));
    let r = hook(&n.b, edit(SB, &n.repo_b, &sub.join("src/lib.rs"))).await;
    assert!(warning(&r).contains(SA), "{r}");
    let free = hook(&n.b, edit(SB, &n.repo_b, &sub.join("src/free.rs"))).await;
    assert_eq!(warning(&free).trim(), "", "{free}");
    let ls = leases(&n).await;
    assert!(
        ls.iter()
            .any(|(s, r, scope)| s == SB && *r == proj_id() && scope == "vendor/sub/src/free.rs"),
        "{ls:?}"
    );
}

#[tokio::test]
async fn planted_git_dir_cannot_unprotect_a_path() {
    // A `.git` planted inside the checkout with the same id is not a worktree of the
    // repository, so a root-anchored protected glob still applies to the path under it.
    let opts = Opts {
        protected: vec!["vendor/**".into()],
        ..Opts::default()
    };
    let n = held_by_a(opts, "vendor/**").await;
    let fake = make_repo(&n.repo_b.join("vendor/x"));
    let r = hook(&n.b, edit(SB, &n.repo_b, &fake.join("src/lib.rs"))).await;
    assert_eq!(decision(&r).as_deref(), Some("deny"), "{r}");
    assert!(warning(&r).contains(SA), "{r}");
}

/// A's lease on `vendor/**` (protected), and B about to edit under a planted `vendor/x`.
async fn protected_vendor() -> Net {
    let opts = Opts {
        protected: vec!["vendor/**".into()],
        ..Opts::default()
    };
    held_by_a(opts, "vendor/**").await
}

#[tokio::test]
async fn planted_git_directory_with_commondir_is_refused() {
    // A `.git` directory inside the checkout whose `commondir` names the real common dir
    // is not a worktree: only the session's own root may have a `.git` directory.
    let n = protected_vendor().await;
    let sub = n.repo_b.join("vendor/x");
    std::fs::create_dir_all(sub.join(".git")).unwrap();
    std::fs::create_dir_all(sub.join("src")).unwrap();
    std::fs::write(sub.join(".git/commondir"), "../../../.git\n").unwrap();
    std::fs::write(sub.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        sub.join(".git/gitdir"),
        format!("{}\n", sub.join(".git").display()),
    )
    .unwrap();
    let r = hook(&n.b, edit(SB, &n.repo_b, &sub.join("src/lib.rs"))).await;
    assert_eq!(decision(&r).as_deref(), Some("deny"), "{r}");
    assert!(warning(&r).contains(SA), "{r}");
}

#[tokio::test]
async fn git_file_naming_an_admin_dir_inside_the_tree_is_refused() {
    // The attacker writes both the admin dir and the `.git` file; the admin dir is not a
    // child of the repository's own `worktrees/`, so the path stays under the session root.
    let n = protected_vendor().await;
    let admin = n.repo_b.join("evil/admin");
    let sub = n.repo_b.join("vendor/y");
    std::fs::create_dir_all(&admin).unwrap();
    std::fs::create_dir_all(sub.join("src")).unwrap();
    std::fs::write(
        admin.join("commondir"),
        format!("{}\n", n.repo_b.join(".git").display()),
    )
    .unwrap();
    std::fs::write(admin.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        admin.join("gitdir"),
        format!("{}\n", sub.join(".git").display()),
    )
    .unwrap();
    std::fs::write(sub.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
    let r = hook(&n.b, edit(SB, &n.repo_b, &sub.join("src/lib.rs"))).await;
    assert_eq!(decision(&r).as_deref(), Some("deny"), "{r}");
    assert!(warning(&r).contains(SA), "{r}");
}

#[tokio::test]
async fn real_nested_worktree_does_not_escape_a_protected_parent_glob() {
    // A real and a forged registration look the same on disk, so a path stays protected
    // under its session-root spelling (`vendor/real/src/lib.rs`) even inside a registered
    // worktree. The worktree-relative scope is leased too, only adding checks.
    let n = protected_vendor().await;
    let wt = add_worktree(&n.repo_b, &n.repo_b.join("vendor/real"), "real");
    let r = hook(&n.b, edit(SB, &n.repo_b, &wt.join("src/lib.rs"))).await;
    assert_eq!(decision(&r).as_deref(), Some("deny"), "{r}");
    assert!(warning(&r).contains(SA), "{r}");
}

#[tokio::test]
async fn nested_worktree_edit_takes_both_spellings() {
    // Unprotected: the edit is checked under the worktree path and the session-root path.
    let n = held_by_a(Opts::default(), ".worktrees/f/src/held.rs").await;
    let wt = add_worktree(&n.repo_b, &n.repo_b.join(".worktrees/f"), "f");
    let r = hook(&n.b, edit(SB, &n.repo_b, &wt.join("src/held.rs"))).await;
    assert!(warning(&r).contains(SA), "{r}");
}
