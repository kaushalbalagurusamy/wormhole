//! A session's repository and root are fixed by where it starts: a later hook `cwd` inside
//! that root, or a change to the repository's git config, does not move them. Paths inside
//! a `.git` are refused to edit tools, and a refused edit leaves no lease behind.

mod common;

use common::*;
use serde_json::json;
use std::fs::{create_dir_all, write};
use std::path::Path;

/// A linked-worktree layout at `wt`, registered in `main`'s `.git/worktrees/<name>`.
fn add_worktree(main: &Path, wt: &Path, name: &str) {
    let admin = main.join(".git/worktrees").join(name);
    create_dir_all(&admin).unwrap();
    write(admin.join("commondir"), "../..\n").unwrap();
    write(admin.join("HEAD"), format!("ref: refs/heads/{name}\n")).unwrap();
    write(
        admin.join("gitdir"),
        format!("{}\n", wt.join(".git").display()),
    )
    .unwrap();
    create_dir_all(wt).unwrap();
    write(wt.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
}

/// `secrets/**` protected; A holds `secrets/k`; B has started in its own checkout.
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
    n
}

async fn expect_deny(n: &Net, cwd: &Path, file: &str) {
    let r = hook(&n.b, pre_edit(SB, cwd, file)).await;
    assert_eq!(decision(&r).as_deref(), Some("deny"), "{file}: {r}");
}

async fn b_leases(n: &Net) -> Vec<String> {
    api_state(&n.hub).await["leases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|l| l["session"] == SB)
        .map(|l| l["scope"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn hook_cwd_below_a_nested_checkout_keeps_the_session_root() {
    let n = setup().await;
    add_worktree(&n.repo_b, &n.repo_b.join("secrets"), "s");
    expect_deny(&n, &n.repo_b.join("secrets"), "k").await;
}

#[tokio::test]
async fn repository_id_stays_as_the_session_found_it() {
    let n = setup().await;
    write(
        n.repo_b.join(".git/config"),
        "[remote \"origin\"]\n\turl = git@example.com:team/proj.git\n[wormhole]\n\trepoid = example.com/other/x\n",
    )
    .unwrap();
    expect_deny(&n, &n.repo_b, "secrets/k").await;
}

#[tokio::test]
async fn edits_inside_git_dirs_are_refused() {
    let n = setup().await;
    for f in [
        ".git/config",
        ".git/worktrees/s/gitdir",
        "secrets/.git",
        "src/.GIT/x",
    ] {
        expect_deny(&n, &n.repo_b, f).await;
    }
    assert!(b_leases(&n).await.is_empty());
}

#[tokio::test]
async fn refused_edit_leaves_no_lease_behind() {
    let n = setup().await;
    add_worktree(&n.repo_b, &n.repo_b.join("secrets"), "s");
    expect_deny(&n, &n.repo_b, "secrets/k").await;
    let ls = b_leases(&n).await;
    assert!(ls.is_empty(), "refused edit left B holding {ls:?}");
}

#[tokio::test]
async fn refused_edit_in_a_nested_worktree_leaves_no_lease_behind() {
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
    write(n.repo_b.join(".worktrees/f/.env"), "x").unwrap();
    expect_deny(&n, &n.repo_b, ".worktrees/f/.env").await;
    let ls = b_leases(&n).await;
    assert!(ls.is_empty(), "refused edit left B holding {ls:?}");
}

#[tokio::test]
async fn protected_path_the_hub_cannot_lease_is_refused() {
    let n = net(Opts {
        protected: vec!["secrets/**".into()],
        ..Opts::default()
    })
    .await;
    hook(&n.a, session_start(SA, &n.repo_a)).await;
    hook(&n.b, session_start(SB, &n.repo_b)).await;
    tool(&n.a, SA, "lease", json!({"scope": "secrets/**"}))
        .await
        .unwrap();
    expect_deny(&n, &n.repo_b, "secrets/**/**/**/**/**/k").await;
}

#[tokio::test]
async fn planted_nested_repository_does_not_move_the_session() {
    let n = setup().await;
    // A nested repository with its own git dir and config, as `git init` would leave it.
    let sub = n.repo_b.join("secrets");
    create_dir_all(sub.join(".git")).unwrap();
    write(sub.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    write(
        sub.join(".git/config"),
        "[remote \"origin\"]\n\turl = git@example.com:team/vendored.git\n",
    )
    .unwrap();
    expect_deny(&n, &sub, "k").await;
}

fn git(dir: &Path, args: &[&str]) {
    let ok = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(ok, "git {args:?}");
}

/// B's checkout as a real git repository with a submodule at `vendor/sub`, whose git dir is
/// `.git/modules/sub`. `.gitmodules` is left untracked (0), staged (1) or committed (2).
/// `vendor/**` is protected and A holds `vendor/sub/src/held.rs`.
async fn with_submodule(tracked: u8) -> (Net, std::path::PathBuf) {
    let n = net(Opts {
        protected: vec!["vendor/**".into()],
        ..Opts::default()
    })
    .await;
    hook(&n.a, session_start(SA, &n.repo_a)).await;
    hook(&n.b, session_start(SB, &n.repo_b)).await;
    tool(
        &n.a,
        SA,
        "lease",
        json!({"scope": "vendor/sub/src/held.rs"}),
    )
    .await
    .unwrap();
    git(&n.repo_b, &["init", "-q"]);
    let sub = n.repo_b.join("vendor/sub");
    let module = n.repo_b.join(".git/modules/sub");
    create_dir_all(n.repo_b.join(".git/modules")).unwrap();
    git(
        &n.repo_b,
        &[
            "init",
            "-q",
            "--separate-git-dir",
            module.to_str().unwrap(),
            sub.to_str().unwrap(),
        ],
    );
    create_dir_all(sub.join("src")).unwrap();
    write(sub.join("src/lib.rs"), "x").unwrap();
    write(sub.join("src/held.rs"), "x").unwrap();
    write(
        n.repo_b.join(".gitmodules"),
        "[submodule \"sub\"]\n\tpath = vendor/sub\n\turl = git@example.com:team/sub.git\n",
    )
    .unwrap();
    if tracked >= 1 {
        git(&n.repo_b, &["add", ".gitmodules"]);
    }
    if tracked >= 2 {
        git(
            &n.repo_b,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.com",
                "commit",
                "-qm",
                "m",
            ],
        );
    }
    (n, sub)
}

async fn b_lease_repos(n: &Net) -> Vec<(String, String)> {
    api_state(&n.hub).await["leases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|l| l["session"] == SB)
        .map(|l| {
            (
                l["repo"].as_str().unwrap().to_string(),
                l["scope"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// Whatever `.gitmodules` says, a cwd in a nested repository under the session root keeps
/// the session there: edits are checked, and protected, under the session-root spelling.
#[tokio::test]
async fn nested_repository_never_moves_the_session() {
    for tracked in 0..=2 {
        let (n, sub) = with_submodule(tracked).await;
        expect_deny(&n, &sub, "src/held.rs").await;
        hook(&n.b, pre_edit(SB, &sub, "src/lib.rs")).await;
        let ls = b_lease_repos(&n).await;
        assert_eq!(
            ls,
            [(proj_id(), "vendor/sub/src/lib.rs".to_string())],
            "tracked {tracked}"
        );
    }
}
