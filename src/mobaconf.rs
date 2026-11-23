//! Import MobaXterm settings exports (`.mobaconf`) and `MobaXterm.ini` files:
//! bookmarked sessions (with folders, private keys, gateways and proxies), SSH
//! port forwards and stored passwords.
//!
//! Passwords exported with a master password (`ExportConfUseMP=1`) use
//! MobaXterm's master-password scheme: key = SHA-512(master)[0..32],
//! IV = AES-256-ECB(key, 0¹⁶), AES-256-CFB8, base64.

use crate::config::{ProxyKind, Session, SessionType, Tunnel, TunnelKind};
use crate::mobarust::{Imported, Secret};
use crate::vault::EntryKind;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes256;
use base64::Engine;
use sha2::{Digest, Sha512};
use std::path::{Path, PathBuf};

pub struct Ini {
    pub sections: Vec<(String, Vec<(String, String)>)>,
    /// The whole export was encrypted (`_@…`); passwords inside may then be plain text.
    pub fully_encrypted: bool,
}

#[derive(Debug, PartialEq)]
pub enum ReadError {
    /// Whole-file encrypted export: ask for the MobaXterm master password.
    NeedMaster,
    WrongMaster,
    Other(String),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::NeedMaster => write!(f, "this export is encrypted with a MobaXterm master password"),
            ReadError::WrongMaster => write!(f, "wrong MobaXterm master password"),
            ReadError::Other(e) => write!(f, "{e}"),
        }
    }
}

impl Ini {
    pub fn parse(text: &str) -> Self {
        let mut sections: Vec<(String, Vec<(String, String)>)> = vec![];
        for raw in text.lines() {
            let line = raw.trim_end_matches('\r');
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                sections.push((name.to_string(), vec![]));
            } else if let (Some((k, v)), Some(sec)) = (line.split_once('='), sections.last_mut()) {
                sec.1.push((k.trim().to_string(), v.to_string()));
            }
        }
        Self { sections, fully_encrypted: false }
    }

    fn section(&self, name: &str) -> &[(String, String)] {
        self.sections.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_slice()).unwrap_or(&[])
    }
}

fn decode_text(bytes: &[u8]) -> String {
    // MobaXterm writes UTF-8 (older versions: ANSI); either way lossy decoding keeps ASCII intact.
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    String::from_utf8(bytes.to_vec()).unwrap_or_else(|_| bytes.iter().map(|&b| b as char).collect())
}

/// Read a `.mobaconf` / `MobaXterm.ini`. Whole-file encrypted exports (`_@` + base64)
/// need the MobaXterm master password.
pub fn read(path: &Path, master: Option<&str>) -> Result<Ini, ReadError> {
    let bytes = std::fs::read(path).map_err(|e| ReadError::Other(format!("{}: {e}", path.display())))?;
    let trimmed = bytes.trim_ascii();
    let mut ini = if trimmed.starts_with(b"_@") {
        let Some(m) = master else { return Err(ReadError::NeedMaster) };
        let blob: String = trimmed.iter().filter(|c| !c.is_ascii_whitespace()).map(|&c| c as char).collect();
        let parsed = Blob::parse(&blob).ok_or_else(|| ReadError::Other("encrypted export is not valid base64".into()))?;
        // the decrypted text must start with an INI section header
        let plain = key_candidates(m)
            .into_iter()
            .map(|k| parsed.decrypt(&k))
            .find(|p| p.strip_prefix(b"\xef\xbb\xbf").unwrap_or(p).starts_with(b"["))
            .ok_or(ReadError::WrongMaster)?;
        let plain = plain.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&plain);
        let mut ini = Ini::parse(&decode_text(plain));
        ini.fully_encrypted = true;
        ini
    } else {
        Ini::parse(&decode_text(&bytes))
    };
    ini.sections.retain(|(n, _)| !n.is_empty());
    if !ini.sections.iter().any(|(n, _)| n.starts_with("Bookmarks") || n == "Passwords") {
        return Err(ReadError::Other("this does not look like a MobaXterm configuration (no [Bookmarks] or [Passwords] section)".into()));
    }
    Ok(ini)
}

// ------------------------------------------------------------------ passwords

// MobaXterm (DCPcrypt, reverse-engineered from MobaXterm 26.5 with Ghidra):
//   key  = SHA-512(password as 8-bit string)[0..32], AES-256
//   EncryptString = base64(AES-CFB8(text))
//   salted values / whole exports: "_@" + 18-char salt + base64, IV = salt[0..16]
//   legacy values (no prefix):    IV = AES-ECB(key, 0¹⁶)
const SALT_LEN: usize = 18;

/// SHA-512 keys to try: the password's UTF-8 bytes, then (for non-ASCII
/// passwords) its 8-bit Latin-1 form, as MobaXterm hashes ANSI strings.
fn key_candidates(master: &str) -> Vec<[u8; 32]> {
    let mut byte_forms = vec![master.as_bytes().to_vec()];
    if !master.is_ascii() && master.chars().all(|c| (c as u32) < 256) {
        byte_forms.push(master.chars().map(|c| c as u8).collect());
    }
    byte_forms
        .into_iter()
        .map(|b| {
            let d = Sha512::digest(&b);
            let mut k = [0u8; 32];
            k.copy_from_slice(&d[..32]);
            k
        })
        .collect()
}

/// AES-256-CFB8. `iv` = None → DCPcrypt's default IV (AES-ECB of a zero block).
fn cfb8(key: &[u8; 32], iv: Option<&[u8]>, data: &[u8], decrypt: bool) -> Vec<u8> {
    let cipher = Aes256::new_from_slice(key).expect("32-byte key");
    let mut shift = [0u8; 16];
    match iv {
        Some(iv) => {
            let n = iv.len().min(16);
            shift[..n].copy_from_slice(&iv[..n]);
        }
        None => {
            let mut b = aes::Block::default();
            cipher.encrypt_block(&mut b);
            shift.copy_from_slice(&b);
        }
    }
    let mut out = Vec::with_capacity(data.len());
    for &x in data {
        let mut b = aes::Block::from(shift);
        cipher.encrypt_block(&mut b);
        let y = x ^ b[0];
        out.push(y);
        // the shift register always takes the ciphertext byte
        let c = if decrypt { x } else { y };
        shift.copy_within(1.., 0);
        shift[15] = c;
    }
    out
}

/// A MobaXterm encrypted string: optional `_@` + salt, then base64 ciphertext.
struct Blob {
    salt: Option<Vec<u8>>,
    data: Vec<u8>,
}

impl Blob {
    fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        match s.strip_prefix("_@") {
            Some(rest) if rest.len() > SALT_LEN => {
                let (salt, b64) = rest.split_at(SALT_LEN);
                Some(Self { salt: Some(salt.as_bytes().to_vec()), data: lenient_b64().decode(b64).ok()? })
            }
            Some(_) => None,
            None if s.starts_with("@_") => None, // older salted variant; not supported
            None => Some(Self { salt: None, data: lenient_b64().decode(s).ok()? }),
        }
    }

    fn decrypt(&self, key: &[u8; 32]) -> Vec<u8> {
        cfb8(key, self.salt.as_deref(), &self.data, true)
    }
}

#[cfg(test)]
fn encrypt_blob(master: &str, salt: Option<&str>, plain: &[u8]) -> String {
    let key = key_candidates(master)[0];
    let ct = cfb8(&key, salt.map(str::as_bytes), plain, false);
    let b64 = base64::engine::general_purpose::STANDARD.encode(ct);
    match salt {
        Some(s) => format!("_@{s}{b64}"),
        None => b64,
    }
}

/// Decrypt one stored value; None if it isn't base64 or doesn't decrypt to text.
/// MobaXterm's base64 may omit padding and leave non-zero trailing bits.
fn lenient_b64() -> base64::engine::GeneralPurpose {
    use base64::engine::{DecodePaddingMode, GeneralPurposeConfig};
    base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true).with_decode_padding_mode(DecodePaddingMode::Indifferent),
    )
}

pub fn decrypt_value(master: &str, value: &str) -> Option<String> {
    let blob = Blob::parse(value)?;
    key_candidates(master).into_iter().find_map(|k| {
        let s = String::from_utf8(blob.decrypt(&k)).ok()?;
        (!s.is_empty() && !s.chars().any(|c| c.is_control())).then_some(s)
    })
}

/// A stored password: `[proto+port:]user@host` → value.
pub struct StoredPassword {
    pub protocol: String,
    pub port: Option<u16>,
    pub user: String,
    pub host: String,
    pub value: String,
}

pub fn stored_passwords(ini: &Ini) -> Vec<StoredPassword> {
    ini.section("Passwords")
        .iter()
        .filter(|(_, v)| !v.trim().is_empty())
        .filter_map(|(k, v)| {
            let (prefix, rest) = match k.split_once(':') {
                Some((p, r)) if r.contains('@') => (p, r),
                _ => ("", k.as_str()),
            };
            let (user, host) = rest.rsplit_once('@')?;
            let letters: String = prefix.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
            let digits: String = prefix.chars().skip_while(|c| c.is_ascii_alphabetic()).collect();
            Some(StoredPassword {
                protocol: letters.to_ascii_lowercase(),
                port: digits.parse().ok(),
                user: user.to_string(),
                host: host.to_string(),
                value: v.clone(),
            })
        })
        .collect()
}

/// Decrypt all passwords; Err if the master password is evidently wrong.
pub fn decrypt_passwords(ini: &Ini, master: &str, sessions: &[Session]) -> Result<Vec<Secret>, String> {
    let stored = stored_passwords(ini);
    let mut ok = vec![];
    let mut bad = 0;
    for p in &stored {
        match decrypt_value(master, &p.value) {
            Some(secret) => ok.push((p, secret)),
            // Inside a fully encrypted export, passwords may be stored in clear.
            None if ini.fully_encrypted && !p.value.trim().is_empty() => ok.push((p, p.value.clone())),
            None => bad += 1,
        }
    }
    if !stored.is_empty() && ok.len() * 5 < stored.len() * 4 {
        return Err(format!("wrong master password ({bad} of {} passwords could not be decrypted)", stored.len()));
    }
    Ok(ok
        .into_iter()
        .map(|(p, secret)| {
            let kind = match p.protocol.as_str() {
                "rdp" => SessionType::Rdp,
                "ftp" => SessionType::Ftp,
                "sftp" => SessionType::Sftp,
                "telnet" => SessionType::Telnet,
                "vnc" => SessionType::Vnc,
                _ => SessionType::Ssh,
            };
            // No port in the key → take it from the matching bookmark.
            let port = p.port.unwrap_or_else(|| {
                sessions
                    .iter()
                    .find(|s| s.host.eq_ignore_ascii_case(&p.host) && s.username == p.user)
                    .map(|s| s.port)
                    .unwrap_or(kind.default_port())
            });
            Secret {
                kind: EntryKind::Password,
                protocol: kind.label().to_string(),
                label: format!("{}:{port}", p.host),
                username: p.user.clone(),
                secret,
            }
        })
        .collect())
}

// ------------------------------------------------------------------ sessions

fn win_path(p: &str, notes: &mut Vec<String>, name: &str) -> String {
    let p = p.trim();
    if p.is_empty() {
        return String::new();
    }
    let home = dirs::home_dir().unwrap_or_default();
    let mapped = if let Some(rest) = p.strip_prefix("_ProfileDir_") {
        home.join(rest.trim_start_matches(['\\', '/']).replace('\\', "/"))
    } else {
        // C:\Users\x\.ssh\id_rsa → try ~/.ssh/<file name>
        let file = p.rsplit(['\\', '/']).next().unwrap_or(p);
        home.join(".ssh").join(file)
    };
    if !mapped.exists() {
        notes.push(format!("'{name}': private key {} not found on this computer (copy it there).", mapped.display()));
    }
    mapped.display().to_string()
}

fn proxy_kind(n: &str) -> ProxyKind {
    // MobaXterm order: None, Socks4, Socks5, Http, Telnet, Local, SSH forwarding, SSH command
    match n {
        "1" => ProxyKind::Socks4,
        "2" => ProxyKind::Socks5,
        "3" => ProxyKind::Http,
        _ => ProxyKind::None,
    }
}

pub fn convert(ini: &Ini) -> Imported {
    let mut out = Imported::default();
    for (section, entries) in &ini.sections {
        if !section.starts_with("Bookmarks") {
            continue;
        }
        let folder = entries.iter().find(|(k, _)| k == "SubRep").map(|(_, v)| v.replace('\\', "/")).unwrap_or_default();
        for (name, value) in entries {
            if name == "SubRep" || name == "ImgNum" {
                continue;
            }
            let parts: Vec<&str> = value.split('#').collect();
            let Some(fields) = parts.get(2) else { continue };
            let f: Vec<&str> = fields.split('%').collect();
            let g = |i: usize| f.get(i).copied().unwrap_or("").trim();
            let port = |i: usize, d: u16| g(i).parse::<u16>().ok().filter(|p| *p != 0).unwrap_or(d);
            let mut s = Session { name: name.trim().to_string(), folder: folder.clone(), ..Default::default() };
            match g(0) {
                "0" | "7" => {
                    s.kind = if g(0) == "0" { SessionType::Ssh } else { SessionType::Sftp };
                    s.host = g(1).into();
                    s.port = port(2, 22);
                    s.username = g(3).into();
                    if s.kind == SessionType::Ssh {
                        s.x11 = g(5) == "-1";
                        s.compression = g(6) == "-1";
                        s.command = g(7).into();
                        if !g(8).is_empty() {
                            let gw_user = if g(10).is_empty() { String::new() } else { format!("{}@", g(10)) };
                            s.jump_host = format!("{gw_user}{}:{}", g(8), port(9, 22));
                        }
                    }
                    s.private_key = win_path(g(14), &mut out.notes, &s.name);
                    s.proxy_kind = proxy_kind(g(19));
                    if s.proxy_kind != ProxyKind::None {
                        s.proxy_host = g(20).into();
                        s.proxy_port = port(21, 1080);
                    }
                    if !matches!(g(19), "" | "0" | "1" | "2" | "3") {
                        out.notes.push(format!("'{}': this proxy type is not supported; imported without proxy.", s.name));
                    }
                }
                "1" => {
                    s.kind = SessionType::Telnet;
                    s.host = g(1).into();
                    s.port = port(2, 23);
                }
                "4" => {
                    s.kind = SessionType::Rdp;
                    s.host = g(1).into();
                    s.port = port(2, 3389);
                    s.username = g(3).into();
                }
                "5" => {
                    s.kind = SessionType::Vnc;
                    s.host = g(1).into();
                    s.port = port(2, 5900);
                }
                "6" => {
                    s.kind = SessionType::Ftp;
                    s.host = g(1).into();
                    s.port = port(2, 21);
                    s.username = g(3).into();
                }
                "12" => {
                    s.kind = SessionType::Mosh;
                    s.host = g(1).into();
                    s.username = g(3).into();
                }
                other => {
                    let what = match other {
                        "8" => "serial",
                        "9" => "file",
                        "10" => "local shell",
                        "11" => "browser",
                        "13" => "AWS S3",
                        "14" => "WSL",
                        _ => "unknown type",
                    };
                    out.skipped.push(format!("{} ({what})", s.name));
                    continue;
                }
            }
            if s.host.is_empty() {
                out.skipped.push(format!("{} (no host)", s.name));
                continue;
            }
            if matches!(s.kind, SessionType::Telnet | SessionType::Rdp | SessionType::Vnc | SessionType::Ftp | SessionType::Mosh) {
                out.notes.push(format!("'{}': {} imported with host/port/user only.", s.name, s.kind.label()));
            }
            out.sessions.push(s);
        }
    }

    // [PortForwarding]  name=Local;user@sshhost:port;rhost:rport;lport;autostart;key;bind;proxy;…
    for (name, v) in ini.section("PortForwarding") {
        let p: Vec<&str> = v.split(';').collect();
        let g = |i: usize| p.get(i).copied().unwrap_or("").trim();
        let (ssh_user, ssh_hostport) = g(1).rsplit_once('@').unwrap_or(("", g(1)));
        let (ssh_host, ssh_port) = ssh_hostport.rsplit_once(':').map(|(h, p)| (h, p.parse().unwrap_or(22))).unwrap_or((ssh_hostport, 22));
        let (rhost, rport) = g(2).rsplit_once(':').map(|(h, p)| (h.to_string(), p.parse().unwrap_or(0))).unwrap_or((String::new(), 0));
        let key = g(5);
        let mut t = Tunnel {
            name: format!("MobaXterm {}", name.trim_end_matches('.')),
            ssh_host: ssh_host.into(),
            ssh_user: ssh_user.into(),
            ssh_port,
            local_port: g(3).parse().unwrap_or(0),
            remote_host: rhost,
            remote_port: rport,
            autostart: g(4) == "1",
            private_key: if key.is_empty() || key.starts_with("No SSH key") { String::new() } else { win_path(key, &mut out.notes, name) },
            ..Default::default()
        };
        t.kind = match g(0) {
            "Remote" => {
                // remote: forwarded port on the server = field 3, destination = field 2
                std::mem::swap(&mut t.local_port, &mut t.remote_port);
                TunnelKind::Remote
            }
            "Dynamic" => TunnelKind::Dynamic,
            _ => TunnelKind::Local,
        };
        if t.ssh_host.is_empty() || t.local_port == 0 {
            out.notes.push(format!("Port forward '{name}' could not be converted."));
            continue;
        }
        out.tunnels.push(t);
    }
    if !ini.section("SSH_Hostkeys").is_empty() {
        out.notes.push("SSH host keys were not imported; ssh will ask to confirm each server's key on first connect.".into());
    }
    out
}

/// Read a secret from the controlling terminal without echo (CLI import).
pub fn read_secret_tty(prompt: &str) -> Option<String> {
    use std::io::{BufRead, Write};
    use std::os::fd::AsRawFd;
    let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").ok()?;
    let fd = tty.as_raw_fd();
    let mut old: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut old) } != 0 {
        return None;
    }
    let mut noecho = old;
    noecho.c_lflag &= !libc::ECHO;
    unsafe { libc::tcsetattr(fd, libc::TCSANOW, &noecho) };
    let mut w = &tty;
    let _ = write!(w, "{prompt}");
    let _ = w.flush();
    let mut line = String::new();
    let r = std::io::BufReader::new(&tty).read_line(&mut line);
    unsafe { libc::tcsetattr(fd, libc::TCSANOW, &old) };
    let _ = writeln!(w);
    r.ok()?;
    Some(line.trim_end_matches(['\r', '\n']).to_string())
}

pub fn default_dir() -> PathBuf {
    dirs::download_dir().unwrap_or_else(|| dirs::home_dir().unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "[Misc]\r\nExportConfUseMP=1\r\n[Bookmarks]\r\nSubRep=\r\nImgNum=42\r\n\
web (root)=#109#0%10.0.0.5%2222%root%%-1%-1%htop%%%%0%0%0%_ProfileDir_\\.ssh\\id_test%%-1%-1%0%2%127.0.0.1%10808%%0%0%1%%0%%%%0%-1%-1%0%%%0#MobaFont%10%0\r\n\
plain (root)=#109#0%10.0.0.6%22%root%%-1%-1%%%%%0%0%0%%%-1%-1%0%0%%1080%%0%0%1%%0%%%%0%-1%-1%0%%%0#MobaFont\r\n\
Ubuntu=#140#14%Ubuntu%0%%%0%0#MobaFont\r\n\
[Bookmarks_1]\r\nSubRep=Prod\\DB\r\nImgNum=41\r\n\
db1=#109#0%10.1.1.1%22%admin%%0%0%%%%%0%0%0%%%-1%-1%0%0%%1080%%0%0%1%%0%%%%0%-1%-1%0%%%0#MobaFont\r\n\
[PortForwarding]\r\n0000.=Local;root@203.0.113.10:22;127.0.0.1:8123;8123;0;No SSH key selected;0.0.0.0;No proxy selected;0\r\n\
[Passwords]\r\n";

    #[test]
    fn converts_bookmarks_folders_proxies_and_forwards() {
        let ini = Ini::parse(SAMPLE);
        let i = convert(&ini);
        assert_eq!(i.sessions.len(), 3);
        let web = &i.sessions[0];
        assert_eq!((web.kind, web.host.as_str(), web.port, web.username.as_str()), (SessionType::Ssh, "10.0.0.5", 2222, "root"));
        assert_eq!((web.proxy_kind, web.proxy_host.as_str(), web.proxy_port), (ProxyKind::Socks5, "127.0.0.1", 10808));
        assert_eq!(web.command, "htop");
        assert!(web.private_key.ends_with("/.ssh/id_test"));
        assert_eq!(i.sessions[1].proxy_kind, ProxyKind::None);
        let db = &i.sessions[2];
        assert_eq!((db.folder.as_str(), db.username.as_str(), db.x11), ("Prod/DB", "admin", false));
        assert_eq!(i.skipped, vec!["Ubuntu (WSL)".to_string()]);
        let t = &i.tunnels[0];
        assert_eq!((t.kind, t.ssh_host.as_str(), t.ssh_user.as_str(), t.local_port, t.remote_host.as_str(), t.remote_port), (TunnelKind::Local, "203.0.113.10", "root", 8123, "127.0.0.1", 8123));
    }

    #[test]
    fn matches_independent_aes_cfb8_vectors() {
        // Generated with Python `cryptography` (AES-256-CFB8, key = SHA-512("M@ster")[..32]).
        let key = key_candidates("M@ster")[0];
        let salted = Blob::parse("_@aGj1t4HlYVqSVssgD1Y+q9pNZ4BPlOvoaEvA==").unwrap();
        assert_eq!(salted.decrypt(&key), b"[Misc]\r\nX=1\r\n");
        let legacy = Blob::parse("+kAuY2wHEA==").unwrap();
        assert_eq!(legacy.decrypt(&key), b"s3cret!");
    }

    #[test]
    fn accepts_non_canonical_base64() {
        // "QR" leaves non-zero trailing bits; "QQ" would be canonical. Strict decoders reject it.
        assert!(base64::engine::general_purpose::STANDARD_NO_PAD.decode("QR").is_err());
        assert_eq!(lenient_b64().decode("QR").unwrap(), b"A");
        assert_eq!(lenient_b64().decode("QQ==").unwrap(), b"A");
    }

    #[test]
    fn reads_whole_file_encrypted_export() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("mobaconf-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("full.mobaconf");
        let inner = "[Misc]\r\nExportConfPartialCrypt=0\r\n[Bookmarks]\r\nSubRep=\r\nweb (root)=#109#0%10.0.0.5%22%root%%-1%-1%%%%%0%0%0%%%-1%-1%0%0%%1080%#MobaFont\r\n[Passwords]\r\nssh22:root@10.0.0.5=plainpw\r\n";
        // exactly MobaXterm's layout: "_@" + 18-char salt + base64(CFB8, IV = salt[0..16])
        std::fs::write(&path, encrypt_blob("M@ster", Some("aGj1t4HlYVqSVssgD1"), inner.as_bytes())).unwrap();
        assert_eq!(read(&path, None).err(), Some(ReadError::NeedMaster));
        assert_eq!(read(&path, Some("nope")).err(), Some(ReadError::WrongMaster));
        let ini = read(&path, Some("M@ster")).unwrap();
        assert!(ini.fully_encrypted);
        let sessions = convert(&ini).sessions;
        assert_eq!(sessions.len(), 1);
        let secrets = decrypt_passwords(&ini, "M@ster", &sessions).unwrap();
        assert_eq!((secrets[0].label.as_str(), secrets[0].secret.as_str()), ("10.0.0.5:22", "plainpw"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn decrypts_master_password_scheme_and_rejects_wrong_password() {
        let ini = Ini::parse(&format!(
            "[Bookmarks]\r\nSubRep=\r\n[Passwords]\r\nssh2222:root@10.0.0.5={}\r\nroot@10.0.0.6={}\r\nrdp3389:bob@win={}\r\n",
            encrypt_blob("M@ster", None, b"s3cret!"),
            encrypt_blob("M@ster", Some("QwErTy0123456789ab"), b"other pw"),
            encrypt_blob("M@ster", None, b"winpass"),
        ));
        let sessions = vec![Session { host: "10.0.0.6".into(), port: 2200, username: "root".into(), ..Default::default() }];
        let s = decrypt_passwords(&ini, "M@ster", &sessions).unwrap();
        let find = |l: &str| s.iter().find(|x| x.label == l).unwrap();
        assert_eq!((find("10.0.0.5:2222").secret.as_str(), find("10.0.0.5:2222").protocol.as_str()), ("s3cret!", "SSH"));
        assert_eq!(find("10.0.0.6:2200").secret, "other pw", "port taken from the bookmark");
        assert_eq!((find("win:3389").protocol.as_str(), find("win:3389").username.as_str()), ("RDP", "bob"));
        assert!(decrypt_passwords(&ini, "wrong", &sessions).is_err());
    }
}

