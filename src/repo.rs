//! Map local paths to a repository id shared across machines, and to repo-relative paths.
//! Reads `.git` directly; does not run git.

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

/// The canonical git common dir of the checkout at `root`, and, for a linked worktree, whether
/// the repository's own record (`<admin>/gitdir`) points back at this checkout.
fn common_dir(root: &Path) -> Option<(PathBuf, bool)> {
    let gitdir = git_dir(&root.join(".git"))?;
    let common = std::fs::read_to_string(gitdir.join("commondir"))
        .map(|c| gitdir.join(c.trim()))
        .unwrap_or_else(|_| gitdir.clone());
    // A main checkout's `.git` is the common dir itself; a linked one must be linked back.
    let linked_back = root.join(".git").is_dir()
        || std::fs::read_to_string(gitdir.join("gitdir")).is_ok_and(|g| {
            let g = PathBuf::from(g.trim());
            let g = if g.is_absolute() { g } else { gitdir.join(g) };
            g.parent()
                .and_then(|p| std::fs::canonicalize(p).ok())
                .zip(std::fs::canonicalize(root).ok())
                .is_some_and(|(a, b)| a == b)
        });
    Some((std::fs::canonicalize(common).ok()?, linked_back))
}

/// Is `wt` a linked worktree that the repository checked out at `root` registered itself?
/// A `.git` planted in a subdirectory, even one copying the config or pointing at a real
/// worktree's admin dir, is not.
pub fn registered_worktree_of(wt: &Path, root: &Path) -> bool {
    // Only the session's own root may have a `.git` directory; a linked worktree's is a
    // regular file (not a symlink), so a planted `.git` directory is refused outright.
    if !std::fs::symlink_metadata(wt.join(".git")).is_ok_and(|m| m.file_type().is_file()) {
        return false;
    }
    match (common_dir(wt), common_dir(root)) {
        (Some((a, linked)), Some((b, _))) => linked && a == b,
        _ => false,
    }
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
