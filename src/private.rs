//! The private lane's local pieces (ADR 0006): the machine key file, sealing and opening
//! with NaCl's `crypto_box`, the pin store and the file-outs read items are written to.

use crypto_box::aead::{Aead, AeadCore, OsRng};
use crypto_box::{PublicKey, SalsaBox, SecretKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const KEY_FILE: &str = "private-key";
pub const PINS_FILE: &str = "private-pins";
pub const FILE_OUT_DIR: &str = "private";

/// Bytes of nonce at the start of a ciphertext.
const NONCE_LEN: usize = 24;
/// Poly1305 tag length: the smallest box is this long.
const TAG_LEN: usize = 16;

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Lowercase hex only; `None` for anything else.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !is_hex(s) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

pub fn is_hex(s: &str) -> bool {
    s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

/// Exactly `n` lowercase hex characters.
pub fn is_hex_len(s: &str, n: usize) -> bool {
    s.len() == n && is_hex(s)
}

/// The first 16 hex characters of a public key.
pub fn fingerprint(public: &str) -> String {
    public.chars().take(16).collect()
}

pub fn public_hex(k: &SecretKey) -> String {
    hex(k.public_key().as_bytes())
}

/// 16 random bytes as 32 hex characters.
pub fn new_id() -> String {
    use crypto_box::aead::rand_core::RngCore;
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    hex(&b)
}

fn euid() -> u32 {
    // SAFETY: geteuid takes no arguments, has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Refuse a path that is a symlink, not a regular file, not ours or not mode 0600.
fn check_private_file(p: &Path) -> Result<(), String> {
    let m = std::fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if !m.file_type().is_file() || m.uid() != euid() || m.mode() & 0o777 != 0o600 {
        return Err(format!(
            "{} must be a regular file owned by this user with mode 600",
            p.display()
        ));
    }
    Ok(())
}

fn create_private(p: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p)
}

/// The machine's secret key in `dir/private-key`, created on first use.
pub fn load_or_create_key(dir: &Path) -> Result<SecretKey, String> {
    let p = dir.join(KEY_FILE);
    match create_private(&p) {
        Ok(mut f) => {
            let k = SecretKey::generate(&mut OsRng);
            f.write_all(hex(&k.to_bytes()).as_bytes())
                .map_err(|e| format!("write {}: {e}", p.display()))?;
            Ok(k)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            check_private_file(&p)?;
            let t = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            let b = unhex(t.trim())
                .filter(|b| b.len() == 32)
                .ok_or_else(|| format!("{} must hold 64 hex characters", p.display()))?;
            SecretKey::from_slice(&b).map_err(|_| format!("{} is not a key", p.display()))
        }
        // Includes ELOOP for a symlink at the path.
        Err(e) => Err(format!("create {}: {e}", p.display())),
    }
}

/// Pinned keys by `user@machine`; a missing file is empty.
pub fn load_pins(dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let p = dir.join(PINS_FILE);
    match std::fs::symlink_metadata(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(format!("{}: {e}", p.display())),
        Ok(_) => check_private_file(&p)?,
    }
    let t = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    serde_json::from_str(&t).map_err(|e| format!("{}: {e}", p.display()))
}

/// Write the pins to a 0600 temporary file, then rename it over the store.
pub fn save_pins(dir: &Path, pins: &BTreeMap<String, String>) -> Result<(), String> {
    let tmp = dir.join(format!("{PINS_FILE}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let mut f = create_private(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
    let body = serde_json::to_string_pretty(pins).map_err(|e| e.to_string())?;
    f.write_all(body.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, dir.join(PINS_FILE)).map_err(|e| format!("rename {}: {e}", tmp.display()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum FirstKey {
    /// Trust on first use: pin a key the first time it is used.
    #[default]
    Tofu,
    /// Refuse until the owner runs `wormhole keys accept`.
    Manual,
}

/// Check `public` for `who` against the pins. `Ok(Some(note))` when it was pinned just now.
pub fn check_pin(
    dir: &Path,
    first: FirstKey,
    who: &str,
    public: &str,
) -> Result<Option<String>, String> {
    let mut pins = load_pins(dir)?;
    let fp = fingerprint(public);
    match pins.get(who) {
        Some(p) if p == public => Ok(None),
        Some(p) => Err(format!(
            "the key for {who} changed (was {}…, now {fp}…); run \"wormhole keys accept {who}\" after checking with them",
            fingerprint(p)
        )),
        None if first == FirstKey::Manual => Err(format!(
            "no accepted key for {who} yet (fingerprint {fp}…); run \"wormhole keys accept {who}\" after checking it with them"
        )),
        None => {
            pins.insert(who.to_string(), public.to_string());
            save_pins(dir, &pins)?;
            Ok(Some(format!(
                "first private message to {who}; key {fp}… pinned"
            )))
        }
    }
}

/// Pin `public` for `who`, replacing any pin.
pub fn pin(dir: &Path, who: &str, public: &str) -> Result<(), String> {
    let mut pins = load_pins(dir)?;
    pins.insert(who.to_string(), public.to_string());
    save_pins(dir, &pins)
}

/// What is sealed: the header travels inside the box because `SalsaBox` takes no
/// associated data.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub id: String,
    pub from: String,
    pub to: String,
    pub expires: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub header: Header,
    pub body: String,
}

fn public_key(hex_key: &str) -> Option<PublicKey> {
    unhex(hex_key)
        .filter(|b| b.len() == 32)
        .and_then(|b| PublicKey::from_slice(&b).ok())
}

/// Hex of `nonce || box(plaintext)` for `recipient`.
pub fn seal(sender: &SecretKey, recipient: &str, plaintext: &[u8]) -> Result<String, String> {
    let pk = public_key(recipient).ok_or("invalid recipient key")?;
    let b = SalsaBox::new(&pk, sender);
    let nonce = SalsaBox::generate_nonce(&mut OsRng);
    let ct = b.encrypt(&nonce, plaintext).map_err(|_| "sealing failed")?;
    let mut out = nonce.to_vec();
    out.extend(ct);
    Ok(hex(&out))
}

/// The plaintext, or `None` if `ct` was not sealed by `sender` for `recipient` or was altered.
pub fn open(recipient: &SecretKey, sender: &str, ct: &str) -> Option<Vec<u8>> {
    let pk = public_key(sender)?;
    let raw = unhex(ct).filter(|r| r.len() >= NONCE_LEN + TAG_LEN)?;
    let nonce = crypto_box::aead::Nonce::<SalsaBox>::from_slice(&raw[..NONCE_LEN]);
    SalsaBox::new(&pk, recipient)
        .decrypt(nonce, &raw[NONCE_LEN..])
        .ok()
}

/// Write `body` to `dir/<seq>-<expires>.txt` (0600, never through a symlink). A copy from an
/// earlier read of the same item is replaced.
pub fn write_file_out(dir: &Path, seq: u64, expires: u64, body: &str) -> Result<PathBuf, String> {
    let p = dir.join(format!("{seq}-{expires}.txt"));
    let _ = std::fs::remove_file(&p);
    let mut f = create_private(&p).map_err(|e| format!("create {}: {e}", p.display()))?;
    f.write_all(body.as_bytes())
        .map_err(|e| format!("write {}: {e}", p.display()))?;
    Ok(std::path::absolute(&p).unwrap_or(p))
}

/// Delete file-outs whose expiry is at or before `now`; every file when `now` is `None`.
pub fn sweep_file_outs(dir: &Path, now: Option<u64>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let expires = name
            .strip_suffix(".txt")
            .and_then(|n| n.split_once('-'))
            .and_then(|(_, x)| x.parse::<u64>().ok());
        if now.is_none_or(|t| expires.is_some_and(|x| x <= t)) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("wh-private-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    #[test]
    fn hex_round_trips_and_refuses_uppercase() {
        assert_eq!(
            unhex(&hex(&[0, 1, 0xab, 0xff])),
            Some(vec![0, 1, 0xab, 0xff])
        );
        assert_eq!(unhex("AB"), None);
        assert_eq!(unhex("abc"), None);
        assert!(is_hex_len(&new_id(), 32));
    }

    #[test]
    fn seal_and_open_round_trip_and_refuse_tampering() {
        let (a, b, c) = (
            SecretKey::generate(&mut OsRng),
            SecretKey::generate(&mut OsRng),
            SecretKey::generate(&mut OsRng),
        );
        let ct = seal(&a, &public_hex(&b), b"secret").unwrap();
        assert_eq!(open(&b, &public_hex(&a), &ct).unwrap(), b"secret");
        // The wrong sender, the wrong recipient and an altered byte all fail.
        assert!(open(&b, &public_hex(&c), &ct).is_none());
        assert!(open(&c, &public_hex(&a), &ct).is_none());
        let mut bad = ct.clone().into_bytes();
        let last = bad.len() - 1;
        bad[last] = if bad[last] == b'0' { b'1' } else { b'0' };
        assert!(open(&b, &public_hex(&a), &String::from_utf8(bad).unwrap()).is_none());
        assert!(open(&b, &public_hex(&a), "00").is_none());
        assert!(open(&b, &public_hex(&a), "zz").is_none());
    }

    #[test]
    fn key_file_is_private_and_reused() {
        let d = dir("key");
        let k = load_or_create_key(&d).unwrap();
        let p = d.join(KEY_FILE);
        assert_eq!(std::fs::metadata(&p).unwrap().mode() & 0o777, 0o600);
        assert!(is_hex_len(&std::fs::read_to_string(&p).unwrap(), 64));
        assert_eq!(public_hex(&load_or_create_key(&d).unwrap()), public_hex(&k));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_or_create_key(&d).unwrap_err().contains(KEY_FILE));
        std::fs::remove_file(&p).unwrap();
        std::fs::write(d.join("elsewhere"), "x").unwrap();
        std::os::unix::fs::symlink(d.join("elsewhere"), &p).unwrap();
        assert!(load_or_create_key(&d).unwrap_err().contains(KEY_FILE));
        std::fs::remove_file(&p).unwrap();
        create_private(&p).unwrap().write_all(b"short").unwrap();
        assert!(load_or_create_key(&d).unwrap_err().contains(KEY_FILE));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn pins_follow_tofu_and_manual_rules() {
        let d = dir("pins");
        let (k1, k2) = ("a".repeat(64), "b".repeat(64));
        let who = "bob@machine-b";
        let err = check_pin(&d, FirstKey::Manual, who, &k1).unwrap_err();
        assert!(
            err.starts_with(
                "no accepted key for bob@machine-b yet (fingerprint aaaaaaaaaaaaaaaa…)"
            ),
            "{err}"
        );
        let note = check_pin(&d, FirstKey::Tofu, who, &k1).unwrap().unwrap();
        assert_eq!(
            note,
            "first private message to bob@machine-b; key aaaaaaaaaaaaaaaa… pinned"
        );
        assert_eq!(check_pin(&d, FirstKey::Manual, who, &k1).unwrap(), None);
        let err = check_pin(&d, FirstKey::Tofu, who, &k2).unwrap_err();
        assert!(
            err.contains("was aaaaaaaaaaaaaaaa…, now bbbbbbbbbbbbbbbb…"),
            "{err}"
        );
        pin(&d, who, &k2).unwrap();
        assert_eq!(check_pin(&d, FirstKey::Tofu, who, &k2).unwrap(), None);
        let m = std::fs::metadata(d.join(PINS_FILE)).unwrap().mode();
        assert_eq!(m & 0o777, 0o600);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn file_outs_are_private_and_swept_by_expiry() {
        let d = dir("out");
        let p = write_file_out(&d, 7, 1000, "body").unwrap();
        assert!(p.is_absolute());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "body");
        assert_eq!(std::fs::metadata(&p).unwrap().mode() & 0o777, 0o600);
        // A second read of a kept item replaces the file.
        write_file_out(&d, 7, 1000, "body").unwrap();
        let q = write_file_out(&d, 8, 5000, "later").unwrap();
        sweep_file_outs(&d, Some(1000));
        assert!(!p.exists() && q.exists());
        sweep_file_outs(&d, None);
        assert!(!q.exists());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
