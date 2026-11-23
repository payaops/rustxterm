//! MCP server (`rustxterm --mcp`): lets AI clients reach saved sessions.
//!
//! Speaks JSON-RPC over stdio. Logins use the password vault through an
//! SSH_ASKPASS helper, so passwords never appear in arguments, in the
//! environment or in anything returned to the client.

use crate::config::{Config, Session, SessionType};
use crate::passwords::{detect_prompt, Prompt};
use crate::session;
use crate::vault::{EntryKind, Vault};
use serde_json::{json, Value};
use std::io::{BufRead, Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const PROTOCOL: &str = "2025-06-18";
const ASKPASS_ENV: &str = "RUSTXTERM_SESSION_ASKPASS";
const MAX_OUTPUT: usize = 100_000;
const RUN_TIMEOUT: u64 = 120;
const COPY_TIMEOUT: u64 = 600;

static STDOUT: Mutex<()> = Mutex::new(());

fn send(v: &Value) {
    let _guard = STDOUT.lock().unwrap();
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{v}");
    let _ = out.flush();
}

pub fn serve() {
    let mut calls = vec![];
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(&line) else {
            send(&json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "Parse error"}}));
            continue;
        };
        // Commands can run for minutes; other requests must not wait for them.
        calls.push(std::thread::spawn(move || {
            if let Some(reply) = handle(&req) {
                send(&reply);
            }
        }));
    }
    // A client that closes stdin still gets the answers already in progress.
    for c in calls {
        let _ = c.join();
    }
}

fn handle(req: &Value) -> Option<Value> {
    let id = req.get("id")?.clone();
    let params = req.get("params").cloned().unwrap_or(Value::Null);
    let result = match req["method"].as_str().unwrap_or("") {
        "initialize" => json!({
            "protocolVersion": params["protocolVersion"].as_str().unwrap_or(PROTOCOL),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "rustxterm", "version": env!("CARGO_PKG_VERSION")},
            "instructions": "Reach the servers saved in RustXterm. Call list_servers first, then pass its id. \
                Logins use saved credentials; passwords are never shown.",
        }),
        "ping" => json!({}),
        "tools/list" => json!({"tools": tools()}),
        "tools/call" => {
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match call(params["name"].as_str().unwrap_or(""), &args) {
                Ok(text) => json!({"content": [{"type": "text", "text": text}]}),
                Err(e) => json!({"content": [{"type": "text", "text": e}], "isError": true}),
            }
        }
        m => {
            let error = json!({"code": -32601, "message": format!("Method not found: {m}")});
            return Some(json!({"jsonrpc": "2.0", "id": id, "error": error}));
        }
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

fn tools() -> Value {
    let server = json!({"type": "string", "description": "Server id from list_servers, or its exact name"});
    let timeout = json!({"type": "integer", "minimum": 1, "description": "Seconds before the local client is stopped"});
    let string = |d: &str| json!({"type": "string", "description": d});
    json!([
        {
            "name": "list_servers",
            "description": "List the sessions saved in RustXterm (no passwords). `ssh` tells whether run_command and file copies work on it.",
            "inputSchema": {"type": "object", "properties": {
                "filter": string("Only sessions whose name, folder, host or user contains this text"),
            }},
        },
        {
            "name": "run_command",
            "description": "Run a command on a saved SSH server and return its exit code and output. No terminal is attached and stdin is empty, so it must not be interactive.",
            "inputSchema": {"type": "object", "required": ["server", "command"], "properties": {
                "server": server,
                "command": string("Command for the remote user's login shell"),
                "timeout": timeout,
            }},
        },
        {
            "name": "upload",
            "description": "Copy a local file or folder to a saved SSH server.",
            "inputSchema": {"type": "object", "required": ["server", "local_path", "remote_path"], "properties": {
                "server": server,
                "local_path": string("Absolute local path"),
                "remote_path": string("Destination path on the server"),
                "timeout": timeout,
            }},
        },
        {
            "name": "download",
            "description": "Copy a file or folder from a saved SSH server to this machine.",
            "inputSchema": {"type": "object", "required": ["server", "remote_path", "local_path"], "properties": {
                "server": server,
                "remote_path": string("Path on the server"),
                "local_path": string("Absolute local destination path"),
                "timeout": timeout,
            }},
        },
        {
            "name": "open_terminal",
            "description": "Open any saved session in a new RustXterm window on the user's desktop, logging in with the saved password. The output is not returned here.",
            "inputSchema": {"type": "object", "required": ["server"], "properties": {"server": server}},
        },
    ])
}

fn call(name: &str, args: &Value) -> Result<String, String> {
    let text = |key: &str| args[key].as_str().filter(|s| !s.is_empty()).ok_or(format!("Missing argument: {key}"));
    let timeout = |default: u64| Duration::from_secs(args["timeout"].as_u64().filter(|t| *t > 0).unwrap_or(default));
    match name {
        "list_servers" => list_servers(args["filter"].as_str().unwrap_or("")),
        "run_command" => {
            let s = ssh_session(text("server")?)?;
            let mut c = ssh_command("ssh", &s);
            c.arg("-T").args(extra_args(&s)).args(["-p", &s.port.to_string()]).arg(dest(&s)).arg(text("command")?);
            run(c, timeout(RUN_TIMEOUT))
        }
        "upload" => {
            let s = ssh_session(text("server")?)?;
            let mut c = scp_command(&s);
            c.arg(text("local_path")?).arg(format!("{}:{}", dest(&s), text("remote_path")?));
            run(c, timeout(COPY_TIMEOUT))
        }
        "download" => {
            let s = ssh_session(text("server")?)?;
            let mut c = scp_command(&s);
            c.arg(format!("{}:{}", dest(&s), text("remote_path")?)).arg(text("local_path")?);
            run(c, timeout(COPY_TIMEOUT))
        }
        "open_terminal" => open_terminal(&find(&Config::load(), text("server")?)?),
        _ => Err(format!("Unknown tool: {name}")),
    }
}

fn is_ssh(s: &Session) -> bool {
    matches!(s.kind, SessionType::Ssh | SessionType::Sftp | SessionType::Mosh)
}

fn list_servers(filter: &str) -> Result<String, String> {
    let cfg = Config::load();
    let vault = Vault::load();
    let filter = filter.to_lowercase();
    let list: Vec<Value> = cfg
        .sessions
        .iter()
        .filter(|s| {
            [s.display_name().as_str(), &s.folder, &s.host, &s.username].iter().any(|f| f.to_lowercase().contains(&filter))
        })
        .map(|s| {
            let r = resolved(s, &vault);
            json!({
                "id": s.id,
                "name": s.display_name(),
                "folder": s.folder,
                "type": s.kind.label(),
                "host": s.host,
                "port": s.port,
                "user": r.username,
                "ssh": is_ssh(s),
                "saved_login": saved_password(&r, &vault),
            })
        })
        .collect();
    serde_json::to_string(&list).map_err(|e| e.to_string())
}

/// `key` is an id or an exact session name; a name shared by sessions is refused.
fn find(cfg: &Config, key: &str) -> Result<Session, String> {
    let key = key.trim();
    if let Some(s) = key.parse::<u64>().ok().and_then(|id| cfg.sessions.iter().find(|s| s.id == id)) {
        return Ok(s.clone());
    }
    let named: Vec<&Session> = cfg.sessions.iter().filter(|s| s.display_name().eq_ignore_ascii_case(key)).collect();
    match named.as_slice() {
        [s] => Ok((*s).clone()),
        [] => Err(format!("No saved session '{key}'. Call list_servers.")),
        many => {
            let ids: Vec<String> = many.iter().map(|s| s.id.to_string()).collect();
            Err(format!("Several sessions are named '{key}'; use an id: {}", ids.join(", ")))
        }
    }
}

/// The session as a terminal tab would connect (credential user, default user).
fn resolved(s: &Session, vault: &Vault) -> Session {
    let mut r = s.clone();
    if !r.credential.is_empty() && r.username.trim().is_empty() {
        if let Some(u) = vault.credential_user(&r.credential) {
            r.username = u;
        }
    }
    session::apply_default_user(&mut r);
    r
}

fn ssh_session(key: &str) -> Result<Session, String> {
    let cfg = Config::load();
    let s = find(&cfg, key)?;
    if !is_ssh(&s) {
        return Err(format!("{} is a {} session; only SSH servers can do this. Use open_terminal.", s.display_name(), s.kind.label()));
    }
    let mut r = resolved(&s, &Vault::load());
    session::apply_global_proxy(&mut r, &cfg.settings.proxy);
    crate::xray::localize(&mut r, &Vault::load())?;
    Ok(r)
}

fn dest(s: &Session) -> String {
    format!("{}@{}", s.username.trim(), s.host.trim())
}

fn extra_args(s: &Session) -> Vec<String> {
    s.extra_args.split_whitespace().map(str::to_string).collect()
}

fn ssh_command(program: &str, s: &Session) -> Command {
    let dir = std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let mut c = Command::new(program);
    if let Ok(exe) = std::env::current_exe() {
        c.env("SSH_ASKPASS", exe).env("SSH_ASKPASS_REQUIRE", "force").env(ASKPASS_ENV, s.id.to_string());
    }
    if let Some(sock) = crate::keys::agent_sock() {
        c.env("SSH_AUTH_SOCK", sock);
    }
    // Nobody can answer a host-key question here: new hosts are remembered,
    // changed keys are refused before a password is sent.
    c.args(["-o", "StrictHostKeyChecking=accept-new"]);
    // One wrong password must not lock the account or trip fail2ban.
    c.args(["-o", "NumberOfPasswordPrompts=1"]);
    // Without a saved password ssh would send an empty one: failed logins for nothing.
    if !saved_password(s, &Vault::load()) {
        c.args(["-o", "PreferredAuthentications=publickey"]);
    }
    c.args(["-o", "ConnectTimeout=20", "-o", "ServerAliveInterval=30"]);
    // Share a connection so that a series of calls logs in only once.
    c.args(["-o", "ControlMaster=auto", "-o", "ControlPersist=120"]);
    c.arg("-o").arg(format!("ControlPath={}", dir.join("rustxterm-mcp-%C").display()));
    c.args(session::proxy_args(s));
    c.envs(session::proxy_env(s, &Vault::load()));
    if !s.private_key.trim().is_empty() {
        c.args(["-i", s.private_key.trim()]);
    }
    if !s.jump_host.trim().is_empty() {
        c.args(["-J", s.jump_host.trim()]);
    }
    c
}

fn scp_command(s: &Session) -> Command {
    let mut c = ssh_command("scp", s);
    c.args(["-r", "-q", "-P", &s.port.to_string()]);
    c
}

/// Read a pipe to its end, keeping only the first `MAX_OUTPUT` bytes.
fn collect(mut pipe: impl Read + Send + 'static) -> Receiver<(Vec<u8>, bool)> {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let (mut kept, mut cut, mut chunk) = (vec![], false, [0u8; 8192]);
        while let Ok(n) = pipe.read(&mut chunk) {
            if n == 0 {
                break;
            }
            let room = MAX_OUTPUT - kept.len();
            kept.extend_from_slice(&chunk[..n.min(room)]);
            cut |= n > room;
        }
        let _ = tx.send((kept, cut));
    });
    rx
}

fn section(title: &str, rx: &Receiver<(Vec<u8>, bool)>) -> String {
    let Ok((data, cut)) = rx.recv_timeout(Duration::from_secs(1)) else {
        return format!("--- {title} ---\n(not read: still held open by a background process)\n");
    };
    if data.is_empty() {
        return String::new();
    }
    let note = if cut { format!("\n(cut at {MAX_OUTPUT} bytes)") } else { String::new() };
    format!("--- {title} ---\n{}{note}\n", String::from_utf8_lossy(&data))
}

fn run(mut c: Command, timeout: Duration) -> Result<String, String> {
    // ssh hides the proxy helper's stderr when ControlPersist is on; it writes here instead.
    static CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let proxy_log = std::env::temp_dir().join(format!("rustxterm-mcp-proxy-{}-{n}.log", std::process::id()));
    c.env(crate::proxy::ERRORS_ENV, &proxy_log);
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().map_err(|e| format!("{}: {e}", c.get_program().display()))?;
    let out = collect(child.stdout.take().ok_or("no stdout")?);
    let err = collect(child.stderr.take().ok_or("no stderr")?);
    let start = Instant::now();
    let status = loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(st) => break Some(st),
            None if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            None => std::thread::sleep(Duration::from_millis(30)),
        }
    };
    let head = match status.and_then(|st| st.code()) {
        Some(0) => "exit code: 0\n".to_string(),
        Some(255) => "exit code: 255 (the connection or login may have failed)\n".to_string(),
        Some(n) => format!("exit code: {n}\n"),
        None => format!("stopped after {}s; the remote command may still be running\n", timeout.as_secs()),
    };
    let proxy = std::fs::read_to_string(&proxy_log).unwrap_or_default();
    let _ = std::fs::remove_file(&proxy_log);
    let proxy = if proxy.is_empty() { String::new() } else { format!("--- proxy ---\n{proxy}") };
    let text = format!("{head}{}{}{proxy}", section("stdout", &out), section("stderr", &err));
    if status.is_some_and(|st| st.success()) { Ok(text) } else { Err(text) }
}

fn open_terminal(s: &Session) -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut c = Command::new(exe);
    c.arg("--session-id").arg(s.id.to_string());
    c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    // The window must outlive this server.
    unsafe {
        use std::os::unix::process::CommandExt;
        c.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut child = c.spawn().map_err(|e| e.to_string())?;
    std::thread::sleep(Duration::from_millis(700));
    match child.try_wait() {
        Ok(Some(st)) => Err(format!("RustXterm exited at once ({st}); is a desktop session reachable from this client?")),
        _ => {
            std::thread::spawn(move || child.wait());
            Ok(format!("Opened {} in a new RustXterm window.", s.display_name()))
        }
    }
}

/// What ssh is asking for, if it is safe to answer for this session.
fn prompt_for(prompt: &str, s: &Session) -> Option<Prompt> {
    let p = detect_prompt(prompt)?;
    // `other@jump's password:` names another login: its password is not ours to send.
    if p == Prompt::Password && prompt.contains('@') && !prompt.contains(&dest(s)) {
        return None;
    }
    Some(p)
}

fn saved_password(s: &Session, vault: &Vault) -> bool {
    let (kind, protocol, label) = password_entry(s);
    vault.contains(kind, &protocol, &label, s.username.trim())
}

/// Vault slot of a session's password, as the terminal auto-fill looks it up.
fn password_entry(s: &Session) -> (EntryKind, String, String) {
    if s.credential.is_empty() {
        (EntryKind::Password, s.kind.label().to_string(), format!("{}:{}", s.host.trim(), s.port))
    } else {
        (EntryKind::Credential, String::new(), s.credential.clone())
    }
}

/// SSH_ASKPASS helper: ssh runs us with its prompt as the argument. Returns
/// None (ssh then gives up) for anything other than a saved secret we can vouch for.
fn askpass_secret(id: &str, prompt: &str) -> Option<String> {
    let cfg = Config::load();
    let vault = Vault::load();
    let s = resolved(&find(&cfg, id).ok()?, &vault);
    match prompt_for(prompt, &s)? {
        Prompt::Password => {
            let (kind, protocol, label) = password_entry(&s);
            let user = if s.credential.is_empty() { s.username.trim() } else { "" };
            vault.get(kind, &protocol, &label, user).ok()?
        }
        Prompt::Passphrase(path) => vault.get(EntryKind::Passphrase, "", &path, "").ok()?,
        _ => None,
    }
}

pub fn askpass_if_requested() {
    let Some(id) = std::env::var(ASKPASS_ENV).ok() else { return };
    let prompt = std::env::args().nth(1).unwrap_or_default();
    match askpass_secret(&id, &prompt) {
        Some(secret) => {
            println!("{secret}");
            std::process::exit(0);
        }
        None => std::process::exit(1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sess(id: u64, name: &str) -> Session {
        Session { id, name: name.into(), kind: SessionType::Ssh, host: "web".into(), port: 22, username: "root".into(), ..Default::default() }
    }

    #[test]
    fn answers_only_prompts_for_this_login() {
        let s = sess(1, "web");
        assert_eq!(prompt_for("root@web's password: ", &s), Some(Prompt::Password));
        assert_eq!(prompt_for("Password: ", &s), Some(Prompt::Password));
        assert_eq!(prompt_for("(root@web) Password: ", &s), Some(Prompt::Password));
        assert_eq!(prompt_for("Enter passphrase for key '/k':", &s), Some(Prompt::Passphrase("/k".into())));
        assert_eq!(prompt_for("root@jump's password: ", &s), None);
        assert_eq!(prompt_for("Are you sure you want to continue connecting (yes/no/[fingerprint])? ", &s), None);
        assert_eq!(prompt_for("Verification code: ", &s), None);
    }

    #[test]
    fn finds_sessions_by_id_or_unique_name() {
        let cfg = Config { sessions: vec![sess(5, "web"), sess(6, "db"), sess(7, "db")], ..Default::default() };
        assert_eq!(find(&cfg, "5").unwrap().id, 5);
        assert_eq!(find(&cfg, "WEB").unwrap().id, 5);
        assert!(find(&cfg, "db").unwrap_err().contains("6, 7"));
        assert!(find(&cfg, "nope").is_err());
    }

    #[test]
    fn notifications_get_no_reply_and_unknown_methods_an_error() {
        assert!(handle(&json!({"method": "notifications/initialized"})).is_none());
        assert_eq!(handle(&json!({"id": 1, "method": "nope"})).unwrap()["error"]["code"], -32601);
        let init = handle(&json!({"id": 2, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})).unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    }
}
