//! Ship-gate probes (batch 2): a `.git` planted under the session root must not move a path
//! out from under a root-anchored protected glob. Every test expects a deny.

mod common;

use common::*;
use serde_json::json;
use std::fs::{create_dir_all, write};
use std::path::{Path, PathBuf};

fn add_worktree(main: &Path, wt: &Path, name: &str) -> PathBuf {
    let admin = main.join(".git/worktrees").join(name);
    create_dir_all(&admin).unwrap();
    write(admin.join("commondir"), "../..\n").unwrap();
    write(admin.join("HEAD"), format!("ref: refs/heads/{name}\n")).unwrap();
    write(
        admin.join("gitdir"),
        format!("{}\n", wt.join(".git").display()),
    )
    .unwrap();
    create_dir_all(wt.join("src")).unwrap();
    write(wt.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
    admin
}

/// A holds the single file `secrets/k`; `secrets/**` is protected. B starts in its checkout.
async fn setup() -> Net {
    let n = net(Opts {
        protected: vec!["secrets/**".into()],
        ..Opts::default()
    })
    .await;
    hook(&n.a, session_start(SA, &n.repo_a)).await;
    hook(&n.b, session_start(SB, &n.repo_b)).await;
    create_dir_all(n.repo_b.join("secrets")).unwrap();
    write(n.repo_b.join("secrets/k"), "k").unwrap();
    tool(&n.a, SA, "lease", json!({"scope": "secrets/k"}))
        .await
        .unwrap();
    // Control: before anything is planted, B is denied.
    let r = hook(&n.b, pre_edit(SB, &n.repo_b, "secrets/k")).await;
    assert_eq!(decision(&r).as_deref(), Some("deny"), "control: {r}");
    n
}

async fn expect_deny(n: &Net, what: &str) {
    let r = hook(&n.b, pre_edit(SB, &n.repo_b, "secrets/k")).await;
    assert_eq!(
        decision(&r).as_deref(),
        Some("deny"),
        "BYPASS via {what}: {r}"
    );
}

#[tokio::test]
async fn p1_agent_made_admin_dir_under_the_real_worktrees_dir() {
    let n = setup().await;
    // The three files an agent would write, each first offered to the edit hook.
    for f in [
        ".git/worktrees/evil/commondir",
        ".git/worktrees/evil/gitdir",
        "secrets/.git",
    ] {
        let r = hook(&n.b, pre_edit(SB, &n.repo_b, f)).await;
        eprintln!("planting {f}: decision {:?}", decision(&r));
    }
    let admin = n.repo_b.join(".git/worktrees/evil");
    create_dir_all(&admin).unwrap();
    write(admin.join("commondir"), "../..\n").unwrap();
    write(
        admin.join("gitdir"),
        format!("{}\n", n.repo_b.join("secrets/.git").display()),
    )
    .unwrap();
    write(
        n.repo_b.join("secrets/.git"),
        format!("gitdir: {}\n", admin.display()),
    )
    .unwrap();
    expect_deny(&n, "agent-made admin dir in .git/worktrees").await;
}

#[tokio::test]
async fn p2_symlinked_git_file() {
    let n = setup().await;
    add_worktree(&n.repo_b, &n.repo_b.join(".worktrees/real"), "real");
    std::os::unix::fs::symlink(
        n.repo_b.join(".worktrees/real/.git"),
        n.repo_b.join("secrets/.git"),
    )
    .unwrap();
    expect_deny(&n, "symlinked .git file").await;
}

#[tokio::test]
async fn p3_hard_linked_git_file() {
    let n = setup().await;
    add_worktree(&n.repo_b, &n.repo_b.join(".worktrees/real"), "real");
    std::fs::hard_link(
        n.repo_b.join(".worktrees/real/.git"),
        n.repo_b.join("secrets/.git"),
    )
    .unwrap();
    expect_deny(&n, "hard-linked .git file").await;
}

#[tokio::test]
async fn p4_gitdir_with_trailing_components() {
    let n = setup().await;
    let real = add_worktree(&n.repo_b, &n.repo_b.join(".worktrees/real"), "real");
    let deep = real.join("sub");
    create_dir_all(&deep).unwrap();
    write(deep.join("commondir"), "../../..\n").unwrap();
    write(
        deep.join("gitdir"),
        format!("{}\n", n.repo_b.join("secrets/.git").display()),
    )
    .unwrap();
    write(
        n.repo_b.join("secrets/.git"),
        format!("gitdir: {}\n", deep.display()),
    )
    .unwrap();
    expect_deny(&n, "gitdir with trailing components").await;
}

#[tokio::test]
async fn p5_dotdot_out_of_a_real_admin_dir() {
    let n = setup().await;
    add_worktree(&n.repo_b, &n.repo_b.join(".worktrees/real"), "real");
    let evil = n.repo_b.join(".git/evilx");
    create_dir_all(&evil).unwrap();
    write(evil.join("commondir"), "..\n").unwrap();
    write(
        evil.join("gitdir"),
        format!("{}\n", n.repo_b.join("secrets/.git").display()),
    )
    .unwrap();
    write(
        n.repo_b.join("secrets/.git"),
        format!(
            "gitdir: {}/.git/worktrees/real/../../evilx\n",
            n.repo_b.display()
        ),
    )
    .unwrap();
    expect_deny(&n, "worktrees/<name>/../").await;
}

#[tokio::test]
async fn p6_symlink_inside_worktrees_to_an_outside_admin_dir() {
    let n = setup().await;
    let evil = n.repo_b.join("evil/admin");
    create_dir_all(&evil).unwrap();
    create_dir_all(n.repo_b.join(".git/worktrees")).unwrap();
    write(
        evil.join("commondir"),
        format!("{}\n", n.repo_b.join(".git").display()),
    )
    .unwrap();
    write(
        evil.join("gitdir"),
        format!("{}\n", n.repo_b.join("secrets/.git").display()),
    )
    .unwrap();
    std::os::unix::fs::symlink(&evil, n.repo_b.join(".git/worktrees/lnk")).unwrap();
    write(
        n.repo_b.join("secrets/.git"),
        format!(
            "gitdir: {}\n",
            n.repo_b.join(".git/worktrees/lnk").display()
        ),
    )
    .unwrap();
    expect_deny(&n, "symlink inside worktrees/").await;
}

#[tokio::test]
async fn p7_read_and_bash_get_no_note_no_lease_no_deny() {
    let n = setup().await;
    let r = hook(
        &n.b,
        pre_tool(
            SB,
            &n.repo_b,
            "Read",
            json!({"file_path": "/etc/hosts"}),
            "toolu_r",
        ),
    )
    .await;
    assert_eq!(r, json!({}), "Read outside the repo");
    let r = hook(
        &n.b,
        pre_tool(
            SB,
            &n.repo_b,
            "Read",
            json!({"file_path": n.repo_b.join("secrets/k")}),
            "toolu_r2",
        ),
    )
    .await;
    assert_eq!(r, json!({}), "Read of a protected held path");
    let r = hook(
        &n.b,
        pre_tool(
            SB,
            &n.repo_b,
            "Bash",
            json!({"command": "x".repeat(5000)}),
            "toolu_b",
        ),
    )
    .await;
    assert_eq!(decision(&r), None, "long Bash: {r}");
    let r = hook(&n.b, pre_edit(SB, &n.repo_b, "../../outside/y.rs")).await;
    eprintln!("outside edit output: {r}");
    let st = api_state(&n.hub).await;
    let mine: Vec<_> = st["leases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|l| l["session"] == SB)
        .collect();
    assert!(mine.is_empty(), "{mine:?}");
}

/// Guard for the fix: a real nested worktree keeps its worktree-relative protection. A fix
/// that falls back to the session-root spelling whenever that spelling is protected would
/// turn this deny into silence (`.worktrees/f/.env` is held by nobody).
#[tokio::test]
async fn p8_nested_worktree_env_stays_denied() {
    let n = net(Opts {
        protected: vec!["**/.env*".into()],
        ..Opts::default()
    })
    .await;
    hook(&n.a, session_start(SA, &n.repo_a)).await;
    hook(&n.b, session_start(SB, &n.repo_b)).await;
    tool(&n.a, SA, "lease", json!({"scope": ".env"}))
        .await
        .unwrap();
    add_worktree(&n.repo_b, &n.repo_b.join(".worktrees/f"), "f");
    let r = hook(&n.b, pre_edit(SB, &n.repo_b, ".worktrees/f/.env")).await;
    assert_eq!(decision(&r).as_deref(), Some("deny"), "{r}");
}

/// Round 2 probe n4: a session-root path over the field limit is refused on main ("too long
/// to check"); a `.git` planted part-way down must not shorten it into an allowed edit.
#[tokio::test]
async fn n4_root_spelling_over_max_field_worktree_spelling_under() {
    let n = net(Opts {
        protected: vec!["**/.env*".into()],
        ..Opts::default()
    })
    .await;
    hook(&n.a, session_start(SA, &n.repo_a)).await;
    hook(&n.b, session_start(SB, &n.repo_b)).await;
    tool(&n.a, SA, "lease", json!({"scope": "dddddd/**"}))
        .await
        .unwrap();
    let (a, b) = ("a".repeat(250), "b".repeat(250));
    let long = format!("dddddd/{a}/{b}/.env");
    assert!(long.len() > 512 && long.len() - 7 <= 512);
    create_dir_all(n.repo_b.join(format!("dddddd/{a}/{b}"))).unwrap();
    write(n.repo_b.join(&long), "x").unwrap();
    let deny = |r: serde_json::Value, what: &str| {
        assert_eq!(decision(&r).as_deref(), Some("deny"), "{what}: {r}");
    };
    deny(
        hook(&n.b, pre_edit(SB, &n.repo_b, "dddddd/.env")).await,
        "control: short held protected",
    );
    deny(
        hook(&n.b, pre_edit(SB, &n.repo_b, &long)).await,
        "control: long path, nothing planted",
    );
    add_worktree(&n.repo_b, &n.repo_b.join("dddddd"), "d");
    deny(
        hook(&n.b, pre_edit(SB, &n.repo_b, &long)).await,
        "BYPASS via over-long root spelling",
    );
}
