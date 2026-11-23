//! VLESS proxy links (`vless://…`, as v2rayN / Hiddify export them).
//!
//! RustXterm does not speak VLESS itself: it runs Xray with a local SOCKS5
//! inbound on 127.0.0.1 and points sessions at that. One Xray process serves the
//! whole app and exits together with it.

use crate::config::{ProxyKind, Session};
use crate::vault::{EntryKind, Vault};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Vault slot of the general proxy's link.
const LINK_LABEL: &str = "vless-link";

pub fn saved_link(vault: &Vault) -> Result<Option<String>, ()> {
    vault.get(EntryKind::Password, crate::session::PROXY_PROTOCOL, LINK_LABEL, "")
}

pub fn has_link(vault: &Vault) -> bool {
    vault.contains(EntryKind::Password, crate::session::PROXY_PROTOCOL, LINK_LABEL, "")
}

pub fn save_link(vault: &mut Vault, link: &str) -> Result<(), String> {
    outbound(link)?;
    vault.put(EntryKind::Password, crate::session::PROXY_PROTOCOL, LINK_LABEL, "", link.trim())
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match (b[i], b.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok())) {
            (b'%', Some(v)) => {
                out.push(v);
                i += 3;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Xray outbound for a `vless://uuid@host:port?params#name` link.
pub fn outbound(link: &str) -> Result<Value, String> {
    let rest = link.trim().strip_prefix("vless://").ok_or("Only vless:// links are supported")?;
    let rest = rest.split('#').next().unwrap_or("");
    let (main, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (id, addr) = main.rsplit_once('@').ok_or("The link has no user id")?;
    let (host, port) = match addr.strip_prefix('[') {
        Some(v6) => {
            let (h, p) = v6.split_once("]:").ok_or("Bad server address in the link")?;
            (h, p)
        }
        None => addr.rsplit_once(':').ok_or("The link has no port")?,
    };
    let port: u16 = port.trim_end_matches('/').parse().map_err(|_| "Bad port in the link")?;
    let q: HashMap<String, String> = query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), percent_decode(v)))
        .collect();
    let get = |k: &str| q.get(k).map(String::as_str).filter(|v| !v.is_empty());

    let mut user = json!({"id": percent_decode(id), "encryption": get("encryption").unwrap_or("none")});
    if let Some(flow) = get("flow") {
        user["flow"] = json!(flow);
    }
    let network = match get("type").unwrap_or("tcp") {
        "raw" => "tcp",
        n => n,
    };
    let mut stream = Map::new();
    stream.insert("network".into(), json!(network));
    let path = get("path").unwrap_or("/");
    let host_header = get("host").unwrap_or("");
    match network {
        "tcp" if get("headerType") == Some("http") => {
            let headers = if host_header.is_empty() { json!({}) } else { json!({"Host": [host_header]}) };
            stream.insert("tcpSettings".into(), json!({"header": {"type": "http", "request": {"path": [path], "headers": headers}}}));
        }
        "tcp" => {}
        "ws" => {
            stream.insert("wsSettings".into(), json!({"path": path, "host": host_header}));
        }
        "httpupgrade" => {
            stream.insert("httpupgradeSettings".into(), json!({"path": path, "host": host_header}));
        }
        "xhttp" | "splithttp" => {
            stream.insert("xhttpSettings".into(), json!({"path": path, "host": host_header, "mode": get("mode").unwrap_or("auto")}));
        }
        "grpc" => {
            let service = get("serviceName").unwrap_or("");
            stream.insert("grpcSettings".into(), json!({"serviceName": service, "multiMode": get("mode") == Some("multi")}));
        }
        other => return Err(format!("Transport '{other}' in the link is not supported")),
    }
    let security = get("security").unwrap_or("none");
    stream.insert("security".into(), json!(security));
    let sni = get("sni").or(get("peer")).unwrap_or(host);
    match security {
        "none" => {}
        "tls" => {
            let mut tls = json!({"serverName": sni});
            if let Some(fp) = get("fp") {
                tls["fingerprint"] = json!(fp);
            }
            if let Some(alpn) = get("alpn") {
                tls["alpn"] = json!(alpn.split(',').collect::<Vec<_>>());
            }
            if get("allowInsecure") == Some("1") {
                tls["allowInsecure"] = json!(true);
            }
            stream.insert("tlsSettings".into(), tls);
        }
        "reality" => {
            let pbk = get("pbk").ok_or("The REALITY link has no public key (pbk)")?;
            stream.insert(
                "realitySettings".into(),
                json!({
                    "serverName": sni,
                    "fingerprint": get("fp").unwrap_or("chrome"),
                    "publicKey": pbk,
                    "shortId": get("sid").unwrap_or(""),
                    "spiderX": get("spx").unwrap_or(""),
                }),
            );
        }
        other => return Err(format!("Security '{other}' in the link is not supported")),
    }
    Ok(json!({
        "protocol": "vless",
        "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
        "streamSettings": stream,
    }))
}

fn config(outbound: &Value, port: u16) -> Value {
    json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"auth": "noauth", "udp": false}}],
        "outbounds": [outbound],
    })
}

/// Running Xray: the link it serves and its local SOCKS port.
struct Running {
    link: String,
    port: u16,
    child: Child,
}

static RUNNING: Mutex<Option<Running>> = Mutex::new(None);

/// PR_SET_PDEATHSIG fires when the *thread* that started the child exits, and
/// the MCP server answers on short-lived threads: start Xray from one that stays.
fn spawn_from_lasting_thread(mut cmd: Command) -> std::io::Result<Child> {
    type Job = (Command, std::sync::mpsc::Sender<std::io::Result<Child>>);
    static SPAWNER: Mutex<Option<std::sync::mpsc::Sender<Job>>> = Mutex::new(None);
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
            Ok(())
        });
    }
    let tx = SPAWNER
        .lock()
        .unwrap()
        .get_or_insert_with(|| {
            let (tx, rx) = std::sync::mpsc::channel::<Job>();
            std::thread::spawn(move || {
                for (mut c, reply) in rx {
                    let _ = reply.send(c.spawn());
                }
            });
            tx
        })
        .clone();
    let (reply, answer) = std::sync::mpsc::channel();
    tx.send((cmd, reply)).map_err(|_| std::io::Error::other("spawner thread gone"))?;
    answer.recv().map_err(|_| std::io::Error::other("spawner thread gone"))?
}

/// Local SOCKS5 port of an Xray instance serving `link`, starting it if needed.
pub fn local_port(link: &str) -> Result<u16, String> {
    let link = link.trim();
    let mut running = RUNNING.lock().unwrap();
    if let Some(r) = running.as_mut() {
        if r.link == link && matches!(r.child.try_wait(), Ok(None)) {
            return Ok(r.port);
        }
        let _ = r.child.kill();
        let _ = r.child.wait();
        *running = None;
    }
    if crate::session::which("xray").is_none() {
        return Err("VLESS links need Xray: install it with `sudo pacman -S xray`".into());
    }
    let port = std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map_err(|e| e.to_string())?.port();
    let dir = std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let base = dir.join(format!("rustxterm-xray-{}", std::process::id()));
    let (conf, log) = (base.with_extension("json"), base.with_extension("log"));
    // The config holds the link's user id: keep it private.
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&conf)
            .map_err(|e| format!("{}: {e}", conf.display()))?;
        f.write_all(config(&outbound(link)?, port).to_string().as_bytes()).map_err(|e| e.to_string())?;
    }
    let out = std::fs::File::create(&log).map_err(|e| e.to_string())?;
    let mut cmd = Command::new("xray");
    cmd.arg("run").arg("-c").arg(&conf).stdin(Stdio::null()).stdout(out.try_clone().map_err(|e| e.to_string())?).stderr(out);
    let mut child = spawn_from_lasting_thread(cmd).map_err(|e| format!("xray: {e}"))?;
    let start = Instant::now();
    // Xray has read it once listening (or failed): don't leave the user id on disk.
    let forget = || {
        let _ = std::fs::remove_file(&conf);
    };
    loop {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            forget();
            break;
        }
        let failed = matches!(child.try_wait(), Ok(Some(_)));
        if failed || start.elapsed() > Duration::from_secs(5) {
            let _ = child.kill();
            let _ = child.wait();
            forget();
            let text = std::fs::read_to_string(&log).unwrap_or_default();
            let last = text.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("no output");
            return Err(format!("Xray did not start: {last}"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    *running = Some(Running { link: link.to_string(), port, child });
    Ok(port)
}

/// Turn a session routed through the VLESS link into one using Xray's local SOCKS port.
pub fn localize(s: &mut Session, vault: &Vault) -> Result<(), String> {
    if s.proxy_kind != ProxyKind::Xray {
        return Ok(());
    }
    let link = match saved_link(vault) {
        Ok(Some(l)) => l,
        Ok(None) => return Err("No VLESS link saved: right-click Proxy in the toolbar to add one".into()),
        Err(()) => return Err("Unlock the password vault to use the VLESS proxy".into()),
    };
    let port = local_port(&link)?;
    s.proxy_kind = ProxyKind::Socks5;
    s.proxy_host = "127.0.0.1".into();
    s.proxy_port = port;
    s.proxy_user.clear();
    Ok(())
}

pub fn stop() {
    if let Some(mut r) = RUNNING.lock().unwrap().take() {
        let _ = r.child.kill();
        let _ = r.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vless_tcp_link_with_encryption() {
        let o = outbound("vless://1111-2222@94.0.0.1:59443?encryption=mlkem768x25519plus.native.0rtt.AbC-_x&security=none&sni=x.ir&fp=chrome&type=tcp&headerType=none#My%20Server").unwrap();
        let v = &o["settings"]["vnext"][0];
        assert_eq!((v["address"].as_str(), v["port"].as_u64()), (Some("94.0.0.1"), Some(59443)));
        assert_eq!(v["users"][0]["id"], "1111-2222");
        assert_eq!(v["users"][0]["encryption"], "mlkem768x25519plus.native.0rtt.AbC-_x");
        assert_eq!(o["streamSettings"]["network"], "tcp");
        assert_eq!(o["streamSettings"]["security"], "none");
    }

    #[test]
    fn vless_reality_and_ws_links() {
        let r = outbound("vless://id@[2001:db8::1]:443?security=reality&pbk=KEY&sid=ab&sni=www.x.com&flow=xtls-rprx-vision").unwrap();
        assert_eq!(r["settings"]["vnext"][0]["address"], "2001:db8::1");
        assert_eq!(r["settings"]["vnext"][0]["users"][0]["flow"], "xtls-rprx-vision");
        assert_eq!(r["streamSettings"]["realitySettings"]["publicKey"], "KEY");
        let w = outbound("vless://id@h:80?type=ws&path=%2Fws%3Fed%3D2048&host=cdn.x.com&security=tls").unwrap();
        assert_eq!(w["streamSettings"]["wsSettings"]["path"], "/ws?ed=2048");
        assert_eq!(w["streamSettings"]["tlsSettings"]["serverName"], "h");
        assert!(outbound("vmess://abc").is_err());
        assert!(outbound("vless://id@h:80?security=reality").is_err());
    }
}
