//! Import profiles from MobaRust (~/.local/share/mobarust/store.mbrs).
//!
//! MBRS v1 layout (55-byte header, then AEAD ciphertext):
//! magic "MBRS" | version 1 | kdf 1 (Argon2id v0x13) | m_cost u32 LE (KiB) |
//! t_cost u32 LE | lanes u8 | salt[16] | nonce[24] | XChaCha20-Poly1305(json)
//! with the whole header as AAD. The passphrase lives in the OS keyring
//! (service "mobarust", user "profile-store").

use crate::config::{Session, SessionType, Tunnel, TunnelKind};
use crate::vault::EntryKind;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;

const HEADER_LEN: usize = 55;
const MAX_M_COST_KIB: u32 = 1024 * 1024;

pub fn store_path() -> PathBuf {
    dirs::data_dir().unwrap_or_default().join("mobarust").join("store.mbrs")
}

/// MobaRust's master passphrase from the OS keyring (same crate + entry it uses).
pub fn keyring_passphrase() -> Result<String, String> {
    keyring::Entry::new("mobarust", "profile-store")
        .and_then(|e| e.get_password())
        .map_err(|e| format!("could not read MobaRust's passphrase from the keyring: {e}"))
}

pub fn decrypt(data: &[u8], passphrase: &str) -> Result<Value, String> {
    if data.len() < HEADER_LEN + 16 || &data[0..4] != b"MBRS" {
        return Err("not a MobaRust store file".into());
    }
    if data[4] != 1 || data[5] != 1 {
        return Err(format!("unsupported MobaRust store format (version {}, kdf {})", data[4], data[5]));
    }
    let u32le = |o: usize| u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
    let (m_cost, t_cost, lanes) = (u32le(6), u32le(10), data[14] as u32);
    if m_cost > MAX_M_COST_KIB {
        return Err("store header asks for an unreasonable amount of memory".into());
    }
    let salt = &data[15..31];
    let nonce = XNonce::try_from(&data[31..55]).map_err(|_| "bad nonce")?;
    let params = argon2::Params::new(m_cost, t_cost, lanes, Some(32)).map_err(|e| format!("bad KDF parameters: {e}"))?;
    let mut key = [0u8; 32];
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| format!("key derivation failed: {e}"))?;
    let cipher = XChaCha20Poly1305::new(&key.into());
    let plain = cipher
        .decrypt(&nonce, Payload { msg: &data[HEADER_LEN..], aad: &data[..HEADER_LEN] })
        .map_err(|_| "wrong passphrase, or the store file is damaged".to_string())?;
    key.fill(0);
    serde_json::from_slice(&plain).map_err(|e| format!("store contents are not valid JSON: {e}"))
}

/// A secret to put in the vault.
pub struct Secret {
    pub kind: EntryKind,
    pub protocol: String,
    pub label: String,
    pub username: String,
    pub secret: String,
}

#[derive(Default)]
pub struct Imported {
    pub sessions: Vec<Session>,
    pub tunnels: Vec<Tunnel>,
    pub secrets: Vec<Secret>,
    pub skipped: Vec<String>,
    pub notes: Vec<String>,
}

fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string()
}

fn port(v: &Value, default: u16) -> u16 {
    v.get("port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()).filter(|p| *p != 0).unwrap_or(default)
}

fn expand(p: &str) -> String {
    match p.strip_prefix("~/") {
        Some(rest) => dirs::home_dir().map(|h| h.join(rest).display().to_string()).unwrap_or_else(|| p.into()),
        None => p.into(),
    }
}

fn dest(user: &str, host: &str, port: u16) -> String {
    let h = if user.is_empty() { host.to_string() } else { format!("{user}@{host}") };
    if port == 22 { h } else { format!("{h}:{port}") }
}

/// `"127.0.0.1:8080"` / `"8080"` → 8080
fn bind_port(bind: &str) -> Option<u16> {
    bind.rsplit(':').next()?.trim().parse().ok()
}

/// `"host:port"` → (host, port)
fn host_port(t: &str) -> Option<(String, u16)> {
    let (h, p) = t.rsplit_once(':')?;
    Some((h.trim_matches(['[', ']']).to_string(), p.trim().parse().ok()?))
}

/// Turn the decrypted store document into RustXterm sessions, tunnels and vault secrets.
pub fn convert(doc: &Value) -> Imported {
    let mut out = Imported::default();
    if doc.get("schema_version").and_then(Value::as_u64).unwrap_or(1) > 1 {
        out.notes.push("Store has a newer schema than this importer knows; imported what could be read.".into());
    }
    let empty = vec![];
    // group id → "Parent/Child" path
    let groups: HashMap<String, (String, Option<String>)> = doc
        .get("groups")
        .and_then(Value::as_array)
        .unwrap_or(&empty)
        .iter()
        .map(|g| (s(g, "id"), (s(g, "name"), g.get("parent").and_then(Value::as_str).map(str::to_string))))
        .collect();
    let folder_of = |gid: Option<&str>| -> String {
        let mut parts = vec![];
        let mut cur = gid.map(str::to_string);
        while let Some(id) = cur {
            let Some((name, parent)) = groups.get(&id) else { break };
            parts.push(name.clone());
            cur = parent.clone();
            if parts.len() > 32 {
                break;
            }
        }
        parts.reverse();
        parts.join("/")
    };
    let profiles = doc.get("profiles").and_then(Value::as_array).unwrap_or(&empty);
    // ssh endpoints by profile id, for jump hosts
    let ssh_dest: HashMap<String, String> = profiles
        .iter()
        .filter_map(|p| {
            let proto = p.get("proto")?;
            let cfg = match proto.get("type")?.as_str()? {
                "ssh" => proto,
                "sftp" => proto.get("ssh")?,
                _ => return None,
            };
            Some((s(p, "id"), dest(&s(cfg, "user"), &s(cfg, "host"), port(cfg, 22))))
        })
        .collect();

    for p in profiles {
        let name = s(p, "name");
        let Some(proto) = p.get("proto") else { continue };
        let kind = s(proto, "type");
        let mut sess = Session { name: name.clone(), folder: folder_of(p.get("group").and_then(Value::as_str)), ..Default::default() };
        if p.get("proxy").is_some_and(|x| !x.is_null()) {
            out.notes.push(format!("'{name}': proxy settings were not imported (not supported)."));
        }
        let mut secret = |kind: EntryKind, protocol: &str, label: String, user: &str, value: Option<&str>| {
            if let Some(v) = value.filter(|v| !v.is_empty()) {
                out.secrets.push(Secret { kind, protocol: protocol.into(), label, username: user.into(), secret: v.into() });
            }
        };
        match kind.as_str() {
            "ssh" | "sftp" => {
                let cfg = if kind == "ssh" { proto } else { proto.get("ssh").unwrap_or(proto) };
                sess.kind = if kind == "ssh" { SessionType::Ssh } else { SessionType::Sftp };
                sess.host = s(cfg, "host");
                sess.port = port(cfg, 22);
                sess.username = s(cfg, "user");
                let label = sess.kind.label();
                let server = format!("{}:{}", sess.host, sess.port);
                let auth = cfg.get("auth");
                match auth.and_then(|a| a.get("method")).and_then(Value::as_str) {
                    Some("password") => {
                        secret(EntryKind::Password, label, server.clone(), &sess.username, auth.and_then(|a| a.get("data")).and_then(Value::as_str));
                    }
                    Some("key_file") => {
                        let data = auth.and_then(|a| a.get("data"));
                        let path = expand(&data.map(|d| s(d, "path")).unwrap_or_default());
                        if !path.is_empty() {
                            secret(EntryKind::Passphrase, "SSH key", path.clone(), "", data.and_then(|d| d.get("passphrase")).and_then(Value::as_str));
                            sess.private_key = path;
                        }
                    }
                    _ => {} // agent / keyboard-interactive: nothing to store
                }
                if kind == "ssh" {
                    if let Some(cmd) = proto.get("startup_cmd").and_then(Value::as_str).filter(|c| !c.trim().is_empty()) {
                        sess.command = cmd.trim().into();
                        sess.keep_open = true;
                    }
                    let env: Vec<String> = proto
                        .get("env")
                        .and_then(Value::as_array)
                        .unwrap_or(&empty)
                        .iter()
                        .filter_map(|kv| Some(format!("-o SetEnv={}={}", kv.get(0)?.as_str()?, kv.get(1)?.as_str()?)))
                        .collect();
                    sess.extra_args = env.join(" ");
                    if let Some(j) = p.get("jump").and_then(Value::as_str) {
                        match ssh_dest.get(j) {
                            Some(d) => sess.jump_host = d.clone(),
                            None => out.notes.push(format!("'{name}': jump host profile not found.")),
                        }
                    }
                    for (i, f) in proto.get("forwards").and_then(Value::as_array).unwrap_or(&empty).iter().enumerate() {
                        let mut t = Tunnel {
                            name: format!("{name} #{}", i + 1),
                            ssh_host: sess.host.clone(),
                            ssh_user: sess.username.clone(),
                            ssh_port: sess.port,
                            private_key: sess.private_key.clone(),
                            autostart: f.get("auto").and_then(Value::as_bool).unwrap_or(false),
                            ..Default::default()
                        };
                        let ok = match s(f, "kind").as_str() {
                            "local" => {
                                t.kind = TunnelKind::Local;
                                t.remote_host = s(f, "target_host");
                                t.remote_port = f.get("target_port").and_then(Value::as_u64).unwrap_or(0) as u16;
                                bind_port(&s(f, "bind")).map(|p| t.local_port = p).is_some() && t.remote_port != 0
                            }
                            "remote" => {
                                t.kind = TunnelKind::Remote;
                                t.remote_port = f.get("bind_port").and_then(Value::as_u64).unwrap_or(0) as u16;
                                host_port(&s(f, "target")).map(|(h, p)| (t.remote_host, t.local_port) = (h, p)).is_some() && t.remote_port != 0
                            }
                            "dynamic" => {
                                t.kind = TunnelKind::Dynamic;
                                bind_port(&s(f, "bind")).map(|p| t.local_port = p).is_some()
                            }
                            _ => false,
                        };
                        if ok {
                            out.tunnels.push(t);
                        } else {
                            out.notes.push(format!("'{name}': a port forward could not be converted."));
                        }
                    }
                }
            }
            "ftp" => {
                sess.kind = SessionType::Ftp;
                sess.host = s(proto, "host");
                sess.port = port(proto, 21);
                sess.username = s(proto, "user");
                sess.passive = proto.get("passive").and_then(Value::as_bool).unwrap_or(true);
                secret(EntryKind::Password, "FTP", format!("{}:{}", sess.host, sess.port), &sess.username, proto.get("password").and_then(Value::as_str));
                if !matches!(s(proto, "security").as_str(), "" | "none") {
                    out.notes.push(format!("'{name}': FTPS is not supported by the ftp client; imported as plain FTP."));
                }
            }
            "telnet" => {
                sess.kind = SessionType::Telnet;
                sess.host = s(proto, "host");
                sess.port = port(proto, 23);
            }
            "rdp" => {
                sess.kind = SessionType::Rdp;
                sess.host = s(proto, "host");
                sess.port = port(proto, 3389);
                sess.username = s(proto, "user");
                sess.domain = s(proto, "domain");
                let (w, h) = (proto.get("width").and_then(Value::as_u64).unwrap_or(0), proto.get("height").and_then(Value::as_u64).unwrap_or(0));
                if w > 0 && h > 0 {
                    sess.resolution = format!("{w}x{h}");
                }
                let mut extra = vec![];
                if proto.get("ignore_cert").and_then(Value::as_bool).unwrap_or(false) {
                    extra.push("/cert:ignore".to_string());
                }
                match s(proto, "security").as_str() {
                    "nla" | "tls" | "rdp" => extra.push(format!("/sec:{}", s(proto, "security"))),
                    _ => {}
                }
                sess.extra_args = extra.join(" ");
                secret(EntryKind::Password, "RDP", format!("{}:{}", sess.host, sess.port), &sess.username, proto.get("password").and_then(Value::as_str));
            }
            other => {
                out.skipped.push(format!("{name} ({other})"));
                continue;
            }
        }
        if sess.host.is_empty() {
            out.skipped.push(format!("{name} (no host)"));
            continue;
        }
        out.sessions.push(sess);
    }
    out
}

#[derive(Default, Debug)]
pub struct Summary {
    pub added: usize,
    pub updated: usize,
    /// Matched an existing session for the same server under another name.
    pub merged: usize,
    pub tunnels: usize,
    pub secrets: usize,
}

/// Merge into the RustXterm config and vault. Re-importing updates the sessions
/// created last time (matched by name + type + host) instead of duplicating them.
pub fn apply(i: Imported, cfg: &mut crate::config::Config, vault: &mut crate::vault::Vault) -> Result<Summary, String> {
    if vault.is_locked() && !i.secrets.is_empty() {
        return Err("Unlock the password vault first".into());
    }
    let mut sum = Summary::default();
    for mut s in i.sessions {
        let same_name = cfg.sessions.iter().position(|x| x.name == s.name && x.kind == s.kind && x.host.eq_ignore_ascii_case(&s.host));
        let same_target = || {
            cfg.sessions.iter().position(|x| {
                x.kind == s.kind && x.host.eq_ignore_ascii_case(&s.host) && x.port == s.port && x.username.trim() == s.username.trim()
            })
        };
        match same_name {
            Some(idx) => {
                s.id = cfg.sessions[idx].id;
                cfg.sessions[idx] = s;
                sum.updated += 1;
            }
            None => match same_target() {
                // Same server already saved under another name: keep its name/folder,
                // only fill in what the import adds.
                Some(idx) => {
                    let x = &mut cfg.sessions[idx];
                    if x.private_key.is_empty() {
                        x.private_key = s.private_key;
                    }
                    if x.proxy_kind == crate::config::ProxyKind::None {
                        (x.proxy_kind, x.proxy_host, x.proxy_port) = (s.proxy_kind, s.proxy_host, s.proxy_port);
                    }
                    if x.jump_host.is_empty() {
                        x.jump_host = s.jump_host;
                    }
                    if x.command.is_empty() {
                        x.command = s.command;
                    }
                    if x.domain.is_empty() {
                        x.domain = s.domain;
                    }
                    sum.merged += 1;
                }
                None => {
                    s.id = cfg.alloc_id();
                    cfg.sessions.push(s);
                    sum.added += 1;
                }
            },
        }
    }
    for t in i.tunnels {
        match cfg.tunnels.iter_mut().find(|x| x.name == t.name) {
            Some(existing) => *existing = t,
            None => cfg.tunnels.push(t),
        }
        sum.tunnels += 1;
    }
    for x in i.secrets {
        vault.put(x.kind, &x.protocol, &x.label, &x.username, &x.secret)?;
        sum.secrets += 1;
    }
    cfg.save();
    Ok(sum)
}

/// One-line description per imported session (no secrets) — for the dry-run listing.
pub fn describe(i: &Imported) -> Vec<String> {
    i.sessions
        .iter()
        .map(|s| {
            let pw = i.secrets.iter().any(|x| {
                x.kind == EntryKind::Password && x.protocol == s.kind.label() && x.label == format!("{}:{}", s.host, s.port) && x.username == s.username
            });
            format!(
                "{:<7} {:<28} {}{}{}",
                s.kind.label(),
                if s.folder.is_empty() { s.name.clone() } else { format!("{}/{}", s.folder, s.name) },
                s.display_name(),
                if pw { "  [password]" } else { "" },
                if s.private_key.is_empty() { String::new() } else { format!("  [key {}]", s.private_key) }
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn decrypts_mbrs_written_like_mobarust() {
        // Build a file exactly like mobarust's encoder (small KDF cost for speed).
        let doc = json!({"schema_version": 1, "profiles": [], "groups": []});
        let (m, t, lanes) = (8u32, 1u32, 1u8);
        let salt = [7u8; 16];
        let nonce = [9u8; 24];
        let mut header = Vec::new();
        header.extend_from_slice(b"MBRS");
        header.extend_from_slice(&[1, 1]);
        header.extend_from_slice(&m.to_le_bytes());
        header.extend_from_slice(&t.to_le_bytes());
        header.push(lanes);
        header.extend_from_slice(&salt);
        header.extend_from_slice(&nonce);
        assert_eq!(header.len(), HEADER_LEN);
        let mut key = [0u8; 32];
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, argon2::Params::new(m, t, 1, Some(32)).unwrap())
            .hash_password_into(b"pass", &salt, &mut key)
            .unwrap();
        let ct = XChaCha20Poly1305::new(&key.into())
            .encrypt(&XNonce::try_from(&nonce[..]).unwrap(), Payload { msg: doc.to_string().as_bytes(), aad: &header })
            .unwrap();
        let file = [header, ct].concat();
        assert_eq!(decrypt(&file, "pass").unwrap(), doc);
        assert!(decrypt(&file, "nope").is_err());
        let mut tampered = file.clone();
        tampered[10] ^= 1; // t_cost changed → AAD mismatch
        assert!(decrypt(&tampered, "pass").is_err());
    }

    #[test]
    fn converts_all_profile_types() {
        let doc = json!({
            "schema_version": 1,
            "groups": [{"id": "g1", "name": "Prod", "parent": null}, {"id": "g2", "name": "Web", "parent": "g1"}],
            "profiles": [
                {"id": "p1", "name": "bastion", "group": "g1", "proto": {"type": "ssh", "host": "gw.example", "port": 2222, "user": "ops",
                    "auth": {"method": "agent"}, "forwards": [
                        {"kind": "local", "bind": "127.0.0.1:5432", "target_host": "db", "target_port": 5432, "auto": true},
                        {"kind": "remote", "bind_host": "0.0.0.0", "bind_port": 9000, "target": "localhost:3000", "auto": false},
                        {"kind": "dynamic", "bind": "1080", "auto": false}]}},
                {"id": "p2", "name": "web1", "group": "g2", "jump": "p1", "proto": {"type": "ssh", "host": "10.0.0.5", "port": 22, "user": "root",
                    "auth": {"method": "password", "data": "pw1"}, "startup_cmd": "htop", "env": [["LANG", "C"]]}},
                {"id": "p3", "name": "keyed", "group": null, "proto": {"type": "sftp", "start_dir": "/srv", "ssh": {"host": "files", "port": 22, "user": "u",
                    "auth": {"method": "key_file", "data": {"path": "/k/id", "passphrase": "kp"}}}}},
                {"id": "p4", "name": "ftp", "group": null, "proto": {"type": "ftp", "host": "f", "port": 21, "user": "a", "password": "fp", "security": "explicit", "passive": false}},
                {"id": "p5", "name": "router", "group": null, "proto": {"type": "telnet", "host": "r1", "port": 23}},
                {"id": "p6", "name": "win", "group": null, "proto": {"type": "rdp", "host": "w", "port": 3389, "user": "PaYa", "password": "rp", "domain": "CORP",
                    "width": 1920, "height": 1080, "security": "nla", "ignore_cert": true}},
                {"id": "p7", "name": "old", "group": null, "proto": {"type": "rclone", "remote": "x:", "start_dir": null}}
            ]
        });
        let i = convert(&doc);
        assert_eq!(i.sessions.len(), 6);
        assert_eq!(i.skipped, vec!["old (rclone)".to_string()]);
        let web = i.sessions.iter().find(|s| s.name == "web1").unwrap();
        assert_eq!((web.folder.as_str(), web.jump_host.as_str(), web.command.as_str()), ("Prod/Web", "ops@gw.example:2222", "htop"));
        assert_eq!(web.extra_args, "-o SetEnv=LANG=C");
        assert!(i.secrets.iter().any(|x| x.kind == EntryKind::Password && x.protocol == "SSH" && x.label == "10.0.0.5:22" && x.username == "root" && x.secret == "pw1"));
        assert!(i.secrets.iter().any(|x| x.kind == EntryKind::Passphrase && x.label == "/k/id" && x.secret == "kp"));
        let rdp = i.sessions.iter().find(|s| s.kind == SessionType::Rdp).unwrap();
        assert_eq!((rdp.domain.as_str(), rdp.resolution.as_str(), rdp.extra_args.as_str()), ("CORP", "1920x1080", "/cert:ignore /sec:nla"));
        assert!(i.secrets.iter().any(|x| x.protocol == "RDP" && x.label == "w:3389" && x.username == "PaYa" && x.secret == "rp"));
        assert_eq!(i.tunnels.len(), 3);
        let t = &i.tunnels[0];
        assert_eq!((t.kind, t.local_port, t.remote_host.as_str(), t.remote_port, t.autostart), (TunnelKind::Local, 5432, "db", 5432, true));
        let r = &i.tunnels[1];
        assert_eq!((r.kind, r.remote_port, r.remote_host.as_str(), r.local_port), (TunnelKind::Remote, 9000, "localhost", 3000));
        assert_eq!((i.tunnels[2].kind, i.tunnels[2].local_port), (TunnelKind::Dynamic, 1080));
        assert!(i.notes.iter().any(|n| n.contains("FTPS")));
    }
}
