//! Map local paths to a repository id shared across machines, and to repo-relative paths.
//! Reads `.git` directly; runs git only to read a committed `.gitmodules`.

use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq)]
pub struct RepoInfo {
    /// The origin remote, normalised (`host/owner/name`), or `local:<dir name>` without one.
    pub id: String,
    pub root: PathBuf,
    pub branch: String,
}

/// Find the repository containing `dir`.
pub fn find(dir: &Path) -> Option<RepoInfo> {
    let mut cur = Some(dir);
    while let Some(d) = cur {
        let dotgit = d.join(".git");
        if let Some(gitdir) = git_dir(&dotgit) {
            // A linked worktree keeps its config in the common dir.
            let common = std::fs::read_to_string(gitdir.join("commondir"))
                .map(|c| gitdir.join(c.trim()))
                .unwrap_or_else(|_| gitdir.clone());
            let config = std::fs::read_to_string(common.join("config")).unwrap_or_default();
            let id = config_value(&config, "wormhole", "repoid")
                .or_else(|| config_value(&config, "remote \"origin\"", "url"))
                .map(|u| normalize_remote(&u))
                .unwrap_or_else(|| {
                    format!(
                        "local:{}",
                        d.file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_default()
                    )
                });
            let head = std::fs::read_to_string(gitdir.join("HEAD")).unwrap_or_default();
            let head = head.trim();
            let branch = head
                .strip_prefix("ref: refs/heads/")
                .map(str::to_string)
                .unwrap_or_else(|| {
                    format!("detached {}", head.chars().take(12).collect::<String>())
                });
            return Some(RepoInfo {
                id,
                root: d.to_path_buf(),
                branch,
            });
        }
        cur = d.parent();
    }
    None
}

fn git_dir(dotgit: &Path) -> Option<PathBuf> {
    if dotgit.is_dir() {
        return Some(dotgit.to_path_buf());
    }
    let s = std::fs::read_to_string(dotgit).ok()?;
    let p = PathBuf::from(s.trim().strip_prefix("gitdir:")?.trim());
    Some(if p.is_absolute() {
        p
    } else {
        dotgit.parent()?.join(p)
    })
}

/// The canonical common git dir of the session's own checkout at `root`: its `.git`
/// directory, or for a linked worktree the dir its admin dir's `commondir` names.
fn session_common_dir(root: &Path) -> Option<PathBuf> {
    let dotgit = root.join(".git");
    let gitdir = git_dir(&dotgit)?;
    let common = if dotgit.is_dir() {
        gitdir
    } else {
        std::fs::read_to_string(gitdir.join("commondir"))
            .map(|c| gitdir.join(c.trim()))
            .unwrap_or(gitdir)
    };
    std::fs::canonicalize(common).ok()
}

/// Does `wt` look like a linked worktree of the repository checked out at `root`: its `.git`
/// a regular file naming a direct child of the session's real `<common>/worktrees/`, whose
/// `commondir` resolves to that common dir and whose `gitdir` points back at `wt/.git`?
/// This refuses a `.git` directory and an admin dir outside `worktrees/`, but it cannot tell
/// an admin dir git made from one an agent wrote into `worktrees/`. So it only chooses an
/// extra, worktree-relative spelling; callers still check the session-root spelling.
pub fn registered_worktree_of(wt: &Path, root: &Path) -> bool {
    let dotgit = wt.join(".git");
    // Only the session's own root may have a `.git` directory.
    if !std::fs::symlink_metadata(&dotgit).is_ok_and(|m| m.file_type().is_file()) {
        return false;
    }
    let canon = |p: PathBuf| std::fs::canonicalize(p).ok();
    let (Some(common), Some(admin)) = (session_common_dir(root), git_dir(&dotgit).and_then(canon))
    else {
        return false;
    };
    if admin.parent() != Some(common.join("worktrees").as_path()) {
        return false;
    }
    let read = |name: &str| {
        std::fs::read_to_string(admin.join(name))
            .ok()
            .map(|v| admin.join(v.trim()))
            .and_then(canon)
    };
    read("commondir") == Some(common.clone()) && read("gitdir") == canon(dotgit)
}

/// The repository id of the submodule checked out at `sub` inside the checkout at `root`,
/// when the staged or committed `.gitmodules` of `root` names it at that path and its git
/// dir is that submodule's own `<common>/modules/<name>`. The id comes from that
/// `.gitmodules` url, never from a config file; a working-tree-only `.gitmodules` does not count.
pub fn registered_submodule(root: &Path, parent_id: &str, sub: &Path) -> Option<String> {
    let canon = |p: &Path| std::fs::canonicalize(p).ok();
    let (croot, csub) = (canon(root)?, canon(sub)?);
    let path = csub.strip_prefix(&croot).ok()?.to_str()?.to_string();
    let (common, gitdir) = (session_common_dir(root)?, session_common_dir(sub)?);
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(["--no-optional-locks", "-c", "core.fsmonitor=false", "-C"])
            .arg(&croot)
            .args(args)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    };
    for blob in [":.gitmodules", "HEAD:.gitmodules"] {
        let Some(paths) = git(&[
            "config",
            "--blob",
            blob,
            "--get-regexp",
            r"^submodule\..*\.path$",
        ]) else {
            continue;
        };
        for line in paths.lines() {
            let Some((key, p)) = line.split_once(' ') else {
                continue;
            };
            let Some(name) = key
                .strip_prefix("submodule.")
                .and_then(|k| k.strip_suffix(".path"))
            else {
                continue;
            };
            if p != path || canon(&common.join("modules").join(name)) != Some(gitdir.clone()) {
                continue;
            }
            let url = git(&[
                "config",
                "--blob",
                blob,
                "--get",
                &format!("submodule.{name}.url"),
            ])?;
            let url = url.trim();
            if !(url.starts_with("./") || url.starts_with("../")) {
                return Some(normalize_remote(url));
            }
            // A relative url is relative to the parent's remote.
            let mut parts: Vec<&str> = parent_id.split('/').collect();
            for seg in url.split('/') {
                match seg {
                    "." | "" => {}
                    ".." => {
                        parts.pop();
                    }
                    s => parts.push(s),
                }
            }
            return Some(normalize_remote(&format!("https://{}", parts.join("/"))));
        }
    }
    None
}

/// `key` in `[section]` of a git config file, compared as git does: section and key names
/// without case, a quoted subsection exactly.
fn config_value(config: &str, section: &str, key: &str) -> Option<String> {
    let mut inside = false;
    for line in config.lines() {
        let l = line.trim();
        if l.starts_with('[') {
            let h = l.trim_matches(|c| c == '[' || c == ']').trim();
            // Section names ignore case; a quoted subsection such as "origin" does not.
            let (h_name, h_sub) = h.split_once('"').unwrap_or((h, ""));
            let (s_name, s_sub) = section.split_once('"').unwrap_or((section, ""));
            inside = h_name.trim().eq_ignore_ascii_case(s_name.trim()) && h_sub == s_sub;
        } else if inside {
            if let Some((k, v)) = l.split_once('=') {
                if k.trim().eq_ignore_ascii_case(key) {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

/// `git@github.com:Owner/Repo.git` and `https://github.com/Owner/Repo` both become
/// `github.com/Owner/Repo`.
pub fn normalize_remote(url: &str) -> String {
    let mut u = url.trim().trim_end_matches('/');
    let had_scheme = u.contains("://");
    if let Some((_, rest)) = u.split_once("://") {
        u = rest;
    }
    // Drop user info.
    if let Some((before, after)) = u.split_once('@') {
        if !before.contains('/') {
            u = after;
        }
    }
    let u = u.strip_suffix(".git").unwrap_or(u);
    let s = if had_scheme {
        u.to_string()
    } else {
        // scp-like host:path
        u.replacen(':', "/", 1)
    };
    // Hosts and paths are compared without case, as GitHub and GitLab treat them.
    let id = match s.split_once('/') {
        Some((host, path)) => format!("{}/{}", host.split(':').next().unwrap_or(""), path),
        None => s,
    };
    id.to_lowercase()
}

/// Repo-relative form of `file` (absolute, or relative to `cwd`), with `/` separators.
/// `None` if it lies outside `root`.
pub fn relative(root: &Path, cwd: &Path, file: &str) -> Option<String> {
    use std::path::Component;
    let joined = cwd.join(file);
    let mut parts: Vec<String> = Vec::new();
    let mut root_parts: Vec<String> = Vec::new();
    for (src, out) in [(root, &mut root_parts), (joined.as_path(), &mut parts)] {
        for c in src.components() {
            match c {
                Component::Normal(s) => out.push(s.to_string_lossy().to_string()),
                Component::ParentDir => {
                    out.pop()?;
                }
                _ => {}
            }
        }
    }
    if parts.len() <= root_parts.len() || parts[..root_parts.len()] != root_parts[..] {
        return None;
    }
    Some(parts[root_parts.len()..].join("/"))
}

/// Like `relative`, but resolved on disk: symlinks and `..` are followed for every
/// component that exists, so `link/x` and `a/../x` name the file they really are. The
/// result must lie under the canonical root. Missing trailing components (a file about to
/// be created) are appended as written, and may not contain `..`.
pub fn canonical_relative(root: &Path, cwd: &Path, file: &str) -> Option<String> {
    use std::path::Component;
    let root = std::fs::canonicalize(root).ok()?;
    let abs = cwd.join(file);
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = abs.clone();
    let base = loop {
        if let Ok(c) = std::fs::canonicalize(&cur) {
            break c;
        }
        match cur.components().next_back()? {
            Component::Normal(n) => tail.push(n.to_os_string()),
            Component::CurDir => {}
            _ => return None,
        }
        cur = cur.parent()?.to_path_buf();
    };
    let mut full = base;
    for n in tail.iter().rev() {
        full.push(n);
    }
    let rel = full.strip_prefix(&root).ok()?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .collect();
    (!parts.is_empty()).then(|| parts.join("/"))
}

/// Does `file` (against `cwd`) end in, or pass through, a symlink that does not resolve?
/// `canonical_relative` cannot see through one, so a path like that is never trusted.
pub fn dangling_symlink(cwd: &Path, file: &str) -> bool {
    let mut cur = cwd.join(file);
    loop {
        if let Ok(m) = std::fs::symlink_metadata(&cur) {
            return m.file_type().is_symlink() && std::fs::metadata(&cur).is_err();
        }
        match cur.parent() {
            Some(p) => cur = p.to_path_buf(),
            None => return false,
        }
    }
}

/// Does the filesystem holding `root` ignore case? (macOS and Windows defaults do.)
pub fn case_insensitive(root: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(root) = std::fs::canonicalize(root) else {
        return false;
    };
    let Some(name) = root.file_name().map(|n| n.to_string_lossy().to_string()) else {
        return false;
    };
    let flipped: String = name
        .chars()
        .map(|c| {
            if c.is_lowercase() {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    if flipped == name {
        return false;
    }
    match (
        std::fs::metadata(&root),
        std::fs::metadata(root.with_file_name(flipped)),
    ) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remotes_normalise_to_one_id() {
        for u in [
            "git@github.com:Owner/Repo.git",
            "https://github.com/Owner/Repo",
            "https://user@github.com/Owner/Repo.git/",
            "ssh://git@github.com/Owner/Repo.git",
        ] {
            assert_eq!(normalize_remote(u), "github.com/owner/repo", "{u}");
        }
    }

    #[test]
    fn relative_rejects_escapes() {
        let root = Path::new("/w/repo");
        let cwd = Path::new("/w/repo/src");
        assert_eq!(
            relative(root, cwd, "/w/repo/src/a.rs").as_deref(),
            Some("src/a.rs")
        );
        assert_eq!(relative(root, cwd, "b.rs").as_deref(), Some("src/b.rs"));
        assert_eq!(
            relative(root, cwd, "../c/./d.rs").as_deref(),
            Some("c/d.rs")
        );
        assert_eq!(relative(root, cwd, "../../etc/passwd"), None);
        assert_eq!(relative(root, cwd, "/w/repository/x"), None);
        assert_eq!(relative(root, cwd, "/w/repo"), None);
    }

    #[test]
    fn submodule_id_comes_from_the_staged_gitmodules() {
        let base = std::env::temp_dir().join(format!("wh-sub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let git = |args: &[&str]| {
            assert!(std::process::Command::new("git")
                .arg("-C")
                .arg(&base)
                .args(args)
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap()
                .success());
        };
        std::fs::create_dir_all(base.join(".git/modules")).unwrap();
        git(&["init", "-q"]);
        let sub = base.join("lib/s");
        let module = base.join(".git/modules/s");
        git(&[
            "init",
            "-q",
            "--separate-git-dir",
            module.to_str().unwrap(),
            sub.to_str().unwrap(),
        ]);
        let gm = "[submodule \"s\"]\n\tpath = lib/s\n\turl = ../S.git\n";
        std::fs::write(base.join(".gitmodules"), gm).unwrap();
        // Working tree only: not registered.
        assert_eq!(
            registered_submodule(&base, "example.com/team/proj", &sub),
            None
        );
        git(&["add", ".gitmodules"]);
        assert_eq!(
            registered_submodule(&base, "example.com/team/proj", &sub).as_deref(),
            Some("example.com/team/s")
        );
        // Another path, or a git dir that is not the module's own, is not the submodule.
        std::fs::create_dir_all(base.join("other/.git")).unwrap();
        assert_eq!(registered_submodule(&base, "x", &base.join("other")), None);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn finds_repo_from_git_dir() {
        let base = std::env::temp_dir().join(format!("wh-repo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join(".git")).unwrap();
        std::fs::create_dir_all(base.join("src/deep")).unwrap();
        std::fs::write(
            base.join(".git/config"),
            "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = git@example.com:team/proj.git\n",
        )
        .unwrap();
        std::fs::write(base.join(".git/HEAD"), "ref: refs/heads/feature/x\n").unwrap();
        let r = find(&base.join("src/deep")).unwrap();
        assert_eq!(r.id, "example.com/team/proj");
        // A per-repository override, for ssh host aliases: git config wormhole.repoId <id>
        std::fs::write(
            base.join(".git/config"),
            "[remote \"origin\"]\n\turl = git@github-work:Team/Proj.git\n[wormhole]\n\trepoid = github.com/Team/Proj\n",
        )
        .unwrap();
        assert_eq!(find(&base).unwrap().id, "github.com/team/proj");
        // git compares key names without case, so `URL` names the origin's url too.
        std::fs::write(
            base.join(".git/config"),
            "[remote \"origin\"]\n\tURL = git@example.com:team/upper.git\n",
        )
        .unwrap();
        assert_eq!(find(&base).unwrap().id, "example.com/team/upper");
        // A subsection name keeps its case: `ORIGIN` is another remote.
        std::fs::write(
            base.join(".git/config"),
            "[remote \"ORIGIN\"]\n\turl = git@example.com:team/other.git\n[Remote \"origin\"]\n\turl = git@example.com:team/proj.git\n",
        )
        .unwrap();
        assert_eq!(find(&base).unwrap().id, "example.com/team/proj");
        assert_eq!(r.branch, "feature/x");
        assert_eq!(r.root, base);
        std::fs::remove_dir_all(&base).unwrap();
    }
}
