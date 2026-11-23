//! Encrypted password vault (MobaXterm "passwords settings" equivalent).
//!
//! Entry metadata (protocol, server, user) is stored in clear so the list can be
//! shown without unlocking; every secret is encrypted with AES-256-GCM.
//! The key is either derived from a master password (Argon2id) or, without a
//! master password, a random key kept in a 0600 file next to the vault.

use aes_gcm::aead::{Aead, Generate, Key, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

const CHECK: &[u8] = b"rustxterm-vault-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryKind {
    /// Password remembered for a session (protocol + server + user).
    Password,
    /// Named credential that sessions can reference.
    Credential,
    /// Passphrase of an SSH private key (label = key path).
    Passphrase,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub kind: EntryKind,
    pub protocol: String,
    /// Server (`host:port`), credential name, or key path.
    pub label: String,
    pub username: String,
    nonce: String,
    secret: String,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct VaultFile {
    master: bool,
    salt: String,
    check_nonce: String,
    check: String,
    entries: Vec<Entry>,
}

pub struct Vault {
    file: VaultFile,
    key: Option<[u8; 32]>,
    /// Storage directory; `None` keeps the vault in memory only (tests).
    dir: Option<PathBuf>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    (0..s.len()).step_by(2).map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect()
}

fn random32() -> [u8; 32] {
    Key::<Aes256Gcm>::generate().into()
}

fn write_private(path: &PathBuf, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(tmp, path)
}

fn derive(password: &str, salt: &[u8]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    argon2::Argon2::default().hash_password_into(password.as_bytes(), salt, &mut out).ok()?;
    Some(out)
}

fn seal(key: &[u8; 32], plain: &[u8]) -> (String, String) {
    let cipher = Aes256Gcm::new(&(*key).into());
    let nonce = Nonce::generate();
    let ct = cipher.encrypt(&nonce, plain).expect("AES-GCM encryption cannot fail");
    (hex(&nonce), hex(&ct))
}

fn open(key: &[u8; 32], nonce: &str, ct: &str) -> Option<Vec<u8>> {
    let cipher = Aes256Gcm::new(&(*key).into());
    let n = unhex(nonce)?;
    let nonce = Nonce::try_from(n.as_slice()).ok()?;
    cipher.decrypt(&nonce, unhex(ct)?.as_slice()).ok()
}

impl Vault {
    fn path(&self) -> Option<PathBuf> {
        self.dir.as_ref().map(|d| d.join("vault.toml"))
    }

    fn device_key(&self) -> [u8; 32] {
        let Some(keyfile) = self.dir.as_ref().map(|d| d.join("vault.key")) else { return random32() };
        if let Some(k) = std::fs::read(&keyfile).ok().filter(|k| k.len() == 32) {
            let mut a = [0u8; 32];
            a.copy_from_slice(&k);
            return a;
        }
        let k = random32();
        let _ = write_private(&keyfile, &k);
        k
    }

    pub fn load() -> Self {
        let dir = crate::config::Config::dir();
        let file: VaultFile =
            std::fs::read_to_string(dir.join("vault.toml")).ok().and_then(|s| toml::from_str(&s).ok()).unwrap_or_default();
        let mut v = Self { file, key: None, dir: Some(dir) };
        if !v.file.master {
            v.key = Some(v.device_key());
        }
        if v.file.check.is_empty() && v.key.is_some() {
            v.write_check();
        }
        v
    }

    fn save(&self) {
        if let (Some(path), Ok(s)) = (self.path(), toml::to_string_pretty(&self.file)) {
            let _ = write_private(&path, s.as_bytes());
        }
    }

    fn write_check(&mut self) {
        if let Some(k) = self.key {
            let (n, c) = seal(&k, CHECK);
            self.file.check_nonce = n;
            self.file.check = c;
            self.save();
        }
    }

    pub fn has_master(&self) -> bool {
        self.file.master
    }

    pub fn is_locked(&self) -> bool {
        self.key.is_none()
    }

    pub fn lock(&mut self) {
        if self.file.master {
            self.key = None;
        }
    }

    /// Try the master password; returns true on success.
    pub fn unlock(&mut self, password: &str) -> bool {
        let Some(salt) = unhex(&self.file.salt) else { return false };
        let Some(key) = derive(password, &salt) else { return false };
        if open(&key, &self.file.check_nonce, &self.file.check).as_deref() == Some(CHECK) {
            self.key = Some(key);
            true
        } else {
            false
        }
    }

    /// Set, change (Some) or remove (None) the master password. Vault must be unlocked.
    pub fn set_master(&mut self, new: Option<&str>) -> Result<(), String> {
        let old = self.key.ok_or("Unlock the vault first")?;
        let plain: Vec<Vec<u8>> = self
            .file
            .entries
            .iter()
            .map(|e| open(&old, &e.nonce, &e.secret).ok_or("Vault entry could not be decrypted"))
            .collect::<Result<_, _>>()?;
        let key = match new {
            Some(pw) => {
                let salt = random32();
                self.file.salt = hex(&salt);
                self.file.master = true;
                derive(pw, &salt).ok_or("Key derivation failed")?
            }
            None => {
                self.file.salt.clear();
                self.file.master = false;
                self.device_key()
            }
        };
        for (e, p) in self.file.entries.iter_mut().zip(plain) {
            let (n, c) = seal(&key, &p);
            e.nonce = n;
            e.secret = c;
        }
        self.key = Some(key);
        self.write_check();
        Ok(())
    }

    pub fn entries(&self) -> &[Entry] {
        &self.file.entries
    }

    pub fn reveal(&self, idx: usize) -> Option<String> {
        let e = self.file.entries.get(idx)?;
        let p = open(self.key.as_ref()?, &e.nonce, &e.secret)?;
        String::from_utf8(p).ok()
    }

    fn find(&self, kind: EntryKind, protocol: &str, label: &str, username: &str) -> Option<usize> {
        self.file.entries.iter().position(|e| {
            e.kind == kind
                && (kind != EntryKind::Password || e.protocol.eq_ignore_ascii_case(protocol))
                && e.label.eq_ignore_ascii_case(label)
                && (username.is_empty() || e.username == username)
        })
    }

    /// Look up a secret. Returns `Err(())` when it exists but the vault is locked.
    pub fn get(&self, kind: EntryKind, protocol: &str, label: &str, username: &str) -> Result<Option<String>, ()> {
        match self.find(kind, protocol, label, username) {
            None => Ok(None),
            Some(_) if self.is_locked() => Err(()),
            Some(i) => Ok(self.reveal(i)),
        }
    }

    pub fn contains(&self, kind: EntryKind, protocol: &str, label: &str, username: &str) -> bool {
        self.find(kind, protocol, label, username).is_some()
    }

    pub fn put(&mut self, kind: EntryKind, protocol: &str, label: &str, username: &str, secret: &str) -> Result<(), String> {
        let key = self.key.ok_or("Vault is locked")?;
        let (nonce, ct) = seal(&key, secret.as_bytes());
        let e = Entry { kind, protocol: protocol.into(), label: label.into(), username: username.into(), nonce, secret: ct };
        let exact = self.file.entries.iter().position(|x| {
            x.kind == kind && x.protocol.eq_ignore_ascii_case(protocol) && x.label.eq_ignore_ascii_case(label) && x.username == username
        });
        match exact {
            Some(i) => self.file.entries[i] = e,
            None => self.file.entries.push(e),
        }
        self.save();
        Ok(())
    }

    /// Replace an entry's metadata and (optionally) its secret.
    pub fn update(&mut self, idx: usize, label: &str, username: &str, secret: Option<&str>) -> Result<(), String> {
        let key = self.key.ok_or("Vault is locked")?;
        let e = self.file.entries.get_mut(idx).ok_or("No such entry")?;
        e.label = label.into();
        e.username = username.into();
        if let Some(s) = secret {
            let (n, c) = seal(&key, s.as_bytes());
            e.nonce = n;
            e.secret = c;
        }
        self.save();
        Ok(())
    }

    pub fn remove(&mut self, idx: usize) {
        if idx < self.file.entries.len() {
            self.file.entries.remove(idx);
            self.save();
        }
    }

    pub fn clear(&mut self, kind: EntryKind) {
        self.file.entries.retain(|e| e.kind != kind);
        self.save();
    }

    pub fn credential_names(&self) -> Vec<String> {
        self.file.entries.iter().filter(|e| e.kind == EntryKind::Credential).map(|e| e.label.clone()).collect()
    }

    pub fn credential_user(&self, name: &str) -> Option<String> {
        self.find(EntryKind::Credential, "", name, "").map(|i| self.file.entries[i].username.clone())
    }

    #[cfg(test)]
    fn in_memory() -> Self {
        let mut v = Self { file: VaultFile::default(), key: Some(random32()), dir: None };
        v.write_check();
        v
    }
}

/// Rough master-password strength 0..=4.
pub fn strength(pw: &str) -> u8 {
    let classes = [
        pw.chars().any(|c| c.is_ascii_lowercase()),
        pw.chars().any(|c| c.is_ascii_uppercase()),
        pw.chars().any(|c| c.is_ascii_digit()),
        pw.chars().any(|c| !c.is_ascii_alphanumeric()),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    let len = pw.chars().count();
    match (len, classes) {
        (0..=5, _) => 0,
        (6..=8, c) if c < 3 => 1,
        (6..=11, _) => 2,
        (_, c) if c >= 3 && len >= 14 => 4,
        _ => 3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_master_change() {
        let mut v = Vault::in_memory();
        v.put(EntryKind::Password, "SSH", "web:22", "root", "s3cret").unwrap();
        assert_eq!(v.get(EntryKind::Password, "ssh", "WEB:22", "root"), Ok(Some("s3cret".into())));
        assert_eq!(v.get(EntryKind::Password, "SSH", "web:22", ""), Ok(Some("s3cret".into())));
        assert_eq!(v.get(EntryKind::Password, "RDP", "web:22", "root"), Ok(None));

        v.set_master(Some("correct horse")).unwrap();
        v.lock();
        assert!(v.is_locked());
        assert_eq!(v.get(EntryKind::Password, "SSH", "web:22", "root"), Err(()));
        assert!(!v.unlock("wrong"));
        assert!(v.unlock("correct horse"));
        assert_eq!(v.get(EntryKind::Password, "SSH", "web:22", "root"), Ok(Some("s3cret".into())));

        v.set_master(None).unwrap();
        assert!(!v.has_master());
        assert_eq!(v.reveal(0).as_deref(), Some("s3cret"));
    }

    #[test]
    fn strength_scale() {
        assert_eq!(strength("abc"), 0);
        assert!(strength("Tr0ub4dor&3xyzzy!") >= 4);
    }
}
