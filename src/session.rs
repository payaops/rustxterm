//! Turns a saved session into the command line that implements it.

use crate::config::{GlobalProxy, ProxyKind, Session, SessionType, Tunnel, TunnelKind};
use std::path::PathBuf;

pub enum Launch {
    /// Run inside an embedded terminal tab.
    Terminal { program: String, args: Vec<String>, ssh: Option<SshTarget> },
    /// Spawn a separate (graphical) program.
    External { program: String, args: Vec<String> },
}

/// Enough to reuse an SSH connection (through its ControlMaster socket)
/// for the SFTP browser and remote monitoring.
#[derive(Clone, Debug)]
pub struct SshTarget {
    pub destination: String,
    pub port: u16,
    pub control_path: PathBuf,
}

impl SshTarget {
    pub fn base_args(&self) -> Vec<String> {
        vec![
            "-o".into(),
            format!("ControlPath={}", self.control_path.display()),
            "-o".into(),
            "BatchMode=yes".into(),
            "-p".into(),
            self.port.to_string(),
        ]
    }
}

pub fn control_path(id: u64) -> PathBuf {
    let dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    dir.join(format!("rustxterm-{}-{id}.sock", std::process::id()))
}

pub fn which(program: &str) -> Option<PathBuf> {
    if program.contains('/') {
        let p = PathBuf::from(program);
        return p.exists().then_some(p);
    }
    std::env::var_os("PATH").and_then(|paths| std::env::split_paths(&paths).map(|d| d.join(program)).find(|p| p.is_file()))
}

/// A shell path may come from another distro (`/bin/fish` on NixOS): when it does not
/// exist, look for a program of the same name in PATH.
fn find_shell(shell: &str) -> Option<String> {
    if which(shell).is_some() {
        return Some(shell.to_string());
    }
    let name = shell.rsplit('/').next().filter(|n| !n.is_empty())?;
    which(name).map(|p| p.display().to_string())
}

/// The configured default shell, or else `$SHELL`, bash or sh, so that a stale setting
/// never keeps local terminals from opening.
pub fn default_shell(configured: &str) -> String {
    let env = std::env::var("SHELL").unwrap_or_default();
    [configured.trim(), env.trim(), "bash", "/bin/sh"].into_iter().find_map(find_shell).unwrap_or_else(|| configured.trim().to_string())
}

/// First installed program among `candidates` (or the first one, so the error names it).
fn pick(candidates: &[&str]) -> String {
    candidates.iter().find(|c| which(c).is_some()).unwrap_or(&candidates[0]).to_string()
}

/// Client programs tried for each session type, in order of preference.
pub fn clients(kind: SessionType) -> &'static [&'static str] {
    match kind {
        SessionType::Rdp => &["xfreerdp3", "sdl-freerdp3", "wlfreerdp3", "xfreerdp", "wlfreerdp"],
        SessionType::Vnc => &["vncviewer", "gvncviewer"],
        SessionType::Serial => &["picocom", "minicom", "screen"],
        _ => &[],
    }
}

/// `-o ProxyCommand=…` using our own `--proxy-connect` relay (SOCKS4/5, HTTP CONNECT).
pub fn proxy_args(s: &Session) -> Vec<String> {
    if s.proxy_kind == ProxyKind::None || s.proxy_host.trim().is_empty() {
        return vec![];
    }
    let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "rustxterm".into());
    // ssh runs ProxyCommand through a shell: quote the user, % would be a token
    let user = s.proxy_user.trim().replace(['\'', '%'], "");
    let user = if user.is_empty() { String::new() } else { format!(" '{user}'") };
    vec![
        "-o".into(),
        format!(
            "ProxyCommand='{}' --proxy-connect {} {} {} %h %p{user}",
            exe.replace('\'', ""),
            s.proxy_kind.arg(),
            s.proxy_host.trim(),
            s.proxy_port
        ),
    ]
}

/// Vault slot of a proxy password.
pub const PROXY_PROTOCOL: &str = "Proxy";

pub fn proxy_label(host: &str, port: u16) -> String {
    format!("{}:{port}", host.trim())
}

/// Environment for the ssh process carrying the proxy password, if the session has one.
pub fn proxy_env(s: &Session, vault: &crate::vault::Vault) -> Vec<(String, String)> {
    if s.proxy_kind == ProxyKind::None || s.proxy_user.trim().is_empty() {
        return vec![];
    }
    let label = proxy_label(&s.proxy_host, s.proxy_port);
    match vault.get(crate::vault::EntryKind::Password, PROXY_PROTOCOL, &label, s.proxy_user.trim()) {
        Ok(Some(pw)) => vec![(crate::proxy::PASSWORD_ENV.to_string(), pw)],
        _ => vec![],
    }
}

/// Route an SSH/SFTP session through the toolbar proxy when it is switched on
/// and its server is in Iran. It replaces any proxy the session has of its own.
pub fn apply_global_proxy(s: &mut Session, p: &GlobalProxy) -> bool {
    let wanted = p.enabled
        && p.configured()
        && matches!(s.kind, SessionType::Ssh | SessionType::Sftp)
        && crate::geoip::host_in_iran(&s.host);
    if wanted {
        s.proxy_kind = p.kind;
        s.proxy_host = p.host.trim().to_string();
        s.proxy_port = p.port;
        s.proxy_user = p.user.trim().to_string();
    }
    wanted
}

pub const DEFAULT_SSH_USER: &str = "root";

fn split_args(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_string).collect()
}

/// User for an SSH-based session that names none, rather than the local account name.
pub fn apply_default_user(s: &mut Session) {
    if matches!(s.kind, SessionType::Ssh | SessionType::Sftp | SessionType::Mosh) && s.username.trim().is_empty() {
        s.username = DEFAULT_SSH_USER.to_string();
    }
}

fn destination(s: &Session) -> String {
    if s.username.trim().is_empty() {
        s.host.trim().to_string()
    } else {
        format!("{}@{}", s.username.trim(), s.host.trim())
    }
}

pub fn build(s: &Session, default_shell: &str, tab_id: u64) -> Launch {
    let dest = destination(s);
    match s.kind {
        SessionType::Ssh => {
            let cp = control_path(tab_id);
            let mut a = vec![
                "-o".into(),
                "ControlMaster=auto".into(),
                "-o".into(),
                format!("ControlPath={}", cp.display()),
                "-o".into(),
                "ControlPersist=60".into(),
                "-o".into(),
                "ServerAliveInterval=60".into(),
                "-p".into(),
                s.port.to_string(),
            ];
            if s.x11 {
                a.push("-X".into());
            }
            if s.compression {
                a.push("-C".into());
            }
            if s.agent_forward {
                a.push("-A".into());
            }
            a.extend(proxy_args(s));
            if !s.private_key.trim().is_empty() {
                a.push("-i".into());
                a.push(s.private_key.trim().into());
            }
            if !s.jump_host.trim().is_empty() {
                a.push("-J".into());
                a.push(s.jump_host.trim().into());
            }
            a.extend(split_args(&s.extra_args));
            if !s.command.trim().is_empty() {
                a.push("-t".into());
            }
            a.push(dest.clone());
            if !s.command.trim().is_empty() {
                let cmd = if s.keep_open {
                    format!("{}; exec $SHELL -l", s.command.trim())
                } else {
                    s.command.trim().to_string()
                };
                a.push(cmd);
            }
            Launch::Terminal {
                program: "ssh".into(),
                args: a,
                ssh: Some(SshTarget { destination: dest, port: s.port, control_path: cp }),
            }
        }
        SessionType::Mosh => {
            let mut a = vec![format!("--ssh=ssh -p {}", s.port)];
            a.extend(split_args(&s.extra_args));
            a.push(dest);
            Launch::Terminal { program: "mosh".into(), args: a, ssh: None }
        }
        SessionType::Telnet => {
            let mut a = split_args(&s.extra_args);
            if !s.username.is_empty() {
                a.push("-l".into());
                a.push(s.username.clone());
            }
            a.push(s.host.trim().into());
            a.push(s.port.to_string());
            Launch::Terminal { program: "telnet".into(), args: a, ssh: None }
        }
        SessionType::Rsh => {
            let mut a = split_args(&s.extra_args);
            if !s.username.is_empty() {
                a.push("-l".into());
                a.push(s.username.clone());
            }
            a.push(s.host.trim().into());
            Launch::Terminal { program: "rsh".into(), args: a, ssh: None }
        }
        SessionType::Sftp => {
            let mut a = vec!["-P".into(), s.port.to_string()];
            a.extend(proxy_args(s));
            if !s.private_key.trim().is_empty() {
                a.push("-i".into());
                a.push(s.private_key.trim().into());
            }
            a.push(dest);
            Launch::Terminal { program: "sftp".into(), args: a, ssh: None }
        }
        SessionType::Ftp => {
            let mut a = vec![];
            if s.passive {
                a.push("-p".into());
            }
            a.push(s.host.trim().into());
            a.push(s.port.to_string());
            Launch::Terminal { program: "ftp".into(), args: a, ssh: None }
        }
        SessionType::Serial => {
            let program = pick(clients(SessionType::Serial));
            let a = match program.as_str() {
                "minicom" => vec!["-D".into(), s.serial_device.clone(), "-b".into(), s.baud.to_string()],
                "screen" => vec![s.serial_device.clone(), s.baud.to_string()],
                _ => {
                    let parity = match s.parity.as_str() {
                        "Odd" => "o",
                        "Even" => "e",
                        _ => "n",
                    };
                    let flow = match s.flow.as_str() {
                        "Xon/Xoff" => "s",
                        "Rts/Cts" => "h",
                        _ => "n",
                    };
                    vec![
                        "-b".into(),
                        s.baud.to_string(),
                        "-d".into(),
                        s.data_bits.to_string(),
                        "-p".into(),
                        s.stop_bits.to_string(),
                        "-y".into(),
                        parity.into(),
                        "-f".into(),
                        flow.into(),
                        s.serial_device.clone(),
                    ]
                }
            };
            Launch::Terminal { program, args: a, ssh: None }
        }
        SessionType::Shell => {
            let sh = match s.shell.trim() {
                "" => self::default_shell(default_shell),
                // chosen for this session: report it when missing instead of using another shell
                own => find_shell(own).unwrap_or_else(|| own.to_string()),
            };
            let mut a = vec!["-l".to_string()];
            if !s.command.trim().is_empty() {
                a = vec!["-c".into(), format!("{}; exec {} -l", s.command.trim(), sh)];
            }
            Launch::Terminal { program: sh, args: a, ssh: None }
        }
        SessionType::Rdp => {
            let mut a = vec![format!("/v:{}:{}", s.host.trim(), s.port)];
            if !s.username.is_empty() {
                a.push(format!("/u:{}", s.username.trim()));
            }
            if !s.domain.trim().is_empty() {
                a.push(format!("/d:{}", s.domain.trim()));
            }
            if !s.rdp_kerberos {
                // Standalone / workgroup servers need NTLM; Kerberos would use the
                // local krb5.conf default realm and fail before falling back.
                a.push("/auth-pkg-list:!kerberos".into());
            }
            if s.fullscreen {
                a.push("+f".into());
            } else if let Some((w, h)) = s.resolution.split_once('x') {
                a.push(format!("/w:{w}"));
                a.push(format!("/h:{h}"));
            } else {
                a.push("+dynamic-resolution".into());
            }
            a.push("/clipboard".into());
            a.extend(split_args(&s.extra_args));
            // Run in a terminal tab: FreeRDP asks for the password / certificate trust on its tty.
            Launch::Terminal { program: pick(clients(SessionType::Rdp)), args: a, ssh: None }
        }
        SessionType::Vnc => {
            let program = pick(clients(SessionType::Vnc));
            let mut a = vec![];
            if program == "gvncviewer" {
                // gtk-vnc takes host:display (display = port - 5900)
                let display = s.port.checked_sub(5900).filter(|d| *d < 100).unwrap_or(0);
                a.push(format!("{}:{display}", s.host.trim()));
            } else {
                if s.view_only {
                    a.push("-ViewOnly".into());
                }
                if s.fullscreen {
                    a.push("-FullScreen".into());
                }
                a.push(format!("{}::{}", s.host.trim(), s.port));
            }
            Launch::External { program, args: a }
        }
        SessionType::Xdmcp => Launch::External {
            program: "Xephyr".into(),
            args: vec!["-query".into(), s.host.trim().into(), "-screen".into(), "1280x800".into(), ":5".into()],
        },
        SessionType::File | SessionType::Browser => {
            Launch::External { program: "xdg-open".into(), args: vec![s.target.trim().into()] }
        }
    }
}

pub fn tunnel_args(t: &Tunnel) -> Vec<String> {
    let mut a = vec!["-N".into(), "-o".into(), "ExitOnForwardFailure=yes".into()];
    match t.kind {
        TunnelKind::Local => {
            a.push("-L".into());
            a.push(format!("{}:{}:{}", t.local_port, t.remote_host, t.remote_port));
        }
        TunnelKind::Remote => {
            a.push("-R".into());
            a.push(format!("{}:{}:{}", t.remote_port, t.remote_host, t.local_port));
        }
        TunnelKind::Dynamic => {
            a.push("-D".into());
            a.push(t.local_port.to_string());
        }
    }
    if !t.private_key.trim().is_empty() {
        a.push("-i".into());
        a.push(t.private_key.trim().into());
    }
    a.push("-p".into());
    a.push(if t.ssh_port == 0 { 22 } else { t.ssh_port }.to_string());
    a.push(if t.ssh_user.is_empty() { t.ssh_host.clone() } else { format!("{}@{}", t.ssh_user, t.ssh_host) });
    a
}

/// Saved sessions matching the search bar, in sidebar order (folders sorted).
pub fn search(sessions: &[Session], query: &str) -> Vec<usize> {
    let q = query.trim().to_lowercase();
    let mut hits: Vec<usize> = (0..sessions.len())
        .filter(|&i| {
            let s = &sessions[i];
            q.is_empty()
                || [s.display_name(), s.host.clone(), s.username.clone(), s.folder.clone(), format!("{}:{}", s.host, s.port)]
                    .iter()
                    .any(|f| f.to_lowercase().contains(&q))
        })
        .collect();
    hits.sort_by(|a, b| sessions[*a].folder.cmp(&sessions[*b].folder));
    hits
}

/// What Enter opens: an exact name/host match, else the top search result.
/// `None` means nothing is saved under that text, so it is a quick connect.
pub fn enter_target(sessions: &[Session], query: &str) -> Option<usize> {
    let q = query.trim();
    if q.is_empty() {
        return None;
    }
    let hits = search(sessions, q);
    hits.iter()
        .copied()
        .find(|&i| sessions[i].display_name().eq_ignore_ascii_case(q) || sessions[i].host.eq_ignore_ascii_case(q))
        .or(hits.first().copied())
}

/// Parse "user@host:port" / "host" quick-connect strings into an SSH session.
/// Moves a session into `folder`, before `before` or else to the end of that folder.
pub fn move_session(sessions: &mut Vec<Session>, id: u64, folder: &str, before: Option<u64>) -> bool {
    let Some(from) = sessions.iter().position(|s| s.id == id).filter(|_| before != Some(id)) else { return false };
    let mut s = sessions.remove(from);
    s.folder = folder.to_string();
    let at = before
        .and_then(|b| sessions.iter().position(|x| x.id == b))
        .or_else(|| sessions.iter().rposition(|x| x.folder == folder).map(|i| i + 1))
        .unwrap_or(sessions.len());
    sessions.insert(at, s);
    true
}

pub fn quick_connect(input: &str) -> Option<Session> {
    let input = input.trim();
    if input.is_empty() {
        return None;
    }
    let (kind, rest) = match input.split_once("://") {
        Some(("telnet", r)) => (SessionType::Telnet, r),
        Some(("sftp", r)) => (SessionType::Sftp, r),
        Some(("ftp", r)) => (SessionType::Ftp, r),
        Some(("rdp", r)) => (SessionType::Rdp, r),
        Some(("vnc", r)) => (SessionType::Vnc, r),
        Some(("mosh", r)) => (SessionType::Mosh, r),
        Some((_, r)) => (SessionType::Ssh, r),
        None => (SessionType::Ssh, input),
    };
    let (user, hostport) = match rest.rsplit_once('@') {
        Some((u, h)) => (u.to_string(), h),
        None => (String::new(), rest),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_string(), p.parse().unwrap()),
        _ => (hostport.to_string(), kind.default_port()),
    };
    if host.is_empty() {
        return None;
    }
    Some(Session { kind, host, port, username: user, ..Default::default() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_paths_from_another_distro() {
        // `sh` is in PATH everywhere, this path nowhere
        let found = default_shell("/no/such/dir/sh");
        assert_eq!(Some(found.as_str()), which("sh").as_deref().and_then(|p| p.to_str()));
        assert_eq!(default_shell("/bin/sh"), "/bin/sh");
        assert!(which(&default_shell("/no/such/shell-xyz")).is_some());
        assert!(which(&default_shell("")).is_some());

        let program = |shell: &str| {
            let s = Session { kind: SessionType::Shell, shell: shell.into(), ..Default::default() };
            match build(&s, "/no/such/dir/sh", 1) {
                Launch::Terminal { program, .. } => program,
                Launch::External { program, .. } => program,
            }
        };
        assert_eq!(program(""), found);
        assert_eq!(program("/other/sh"), found);
        // a missing shell chosen for the session is reported, not replaced
        assert_eq!(program("/no/such/shell-xyz"), "/no/such/shell-xyz");
    }

    #[test]
    fn global_proxy_for_every_iranian_server() {
        let p = GlobalProxy { enabled: true, kind: ProxyKind::Socks5, host: "10.0.0.9".into(), port: 1080, user: "bob".into() };
        let mut ir = Session { host: "2.144.0.10".into(), ..Default::default() };
        assert!(apply_global_proxy(&mut ir, &p));
        assert_eq!((ir.proxy_kind, ir.proxy_host.as_str(), ir.proxy_user.as_str()), (ProxyKind::Socks5, "10.0.0.9", "bob"));
        let args = proxy_args(&ir).join(" ");
        assert!(args.ends_with("%h %p 'bob'"), "{args}");

        let mut other = Session { host: "8.8.8.8".into(), ..Default::default() };
        assert!(!apply_global_proxy(&mut other, &p));
        assert_eq!(other.proxy_kind, ProxyKind::None);

        // the general proxy wins over a session's own proxy
        let mut own = Session { host: "2.144.0.10".into(), proxy_kind: ProxyKind::Http, proxy_host: "own".into(), ..Default::default() };
        assert!(apply_global_proxy(&mut own, &p));
        assert_eq!((own.proxy_kind, own.proxy_host.as_str()), (ProxyKind::Socks5, "10.0.0.9"));

        let off = GlobalProxy { enabled: false, ..p.clone() };
        assert!(!apply_global_proxy(&mut Session { host: "2.144.0.10".into(), ..Default::default() }, &off));
        let rdp = &mut Session { host: "2.144.0.10".into(), kind: SessionType::Rdp, ..Default::default() };
        assert!(!apply_global_proxy(rdp, &p));
    }

    #[test]
    fn ssh_sessions_default_to_root() {
        let mut s = quick_connect("10.0.0.5").unwrap();
        apply_default_user(&mut s);
        assert_eq!(s.username, "root");
        let mut s = quick_connect("bob@10.0.0.5").unwrap();
        apply_default_user(&mut s);
        assert_eq!(s.username, "bob");
        let mut s = quick_connect("telnet://router").unwrap();
        apply_default_user(&mut s);
        assert_eq!(s.username, "", "only SSH-based sessions");
    }

    #[test]
    fn quick_connect_parses_user_host_port() {
        let s = quick_connect("root@10.0.0.5:2222").unwrap();
        assert_eq!((s.kind, s.username.as_str(), s.host.as_str(), s.port), (SessionType::Ssh, "root", "10.0.0.5", 2222));
        let s = quick_connect("telnet://router").unwrap();
        assert_eq!((s.kind, s.host.as_str(), s.port), (SessionType::Telnet, "router", 23));
        assert!(quick_connect("  ").is_none());
    }

    #[test]
    fn dragging_moves_sessions_between_folders() {
        let mk = |id, folder: &str| Session { id, folder: folder.into(), ..Session::default() };
        let mut v = vec![mk(1, ""), mk(2, "a"), mk(3, "a"), mk(4, "b")];
        let order = |v: &[Session]| v.iter().map(|s| (s.id, s.folder.clone())).collect::<Vec<_>>();

        assert!(move_session(&mut v, 1, "a", Some(3)));
        assert_eq!(order(&v), [(2, "a".into()), (1, "a".into()), (3, "a".into()), (4, "b".into())]);
        assert!(move_session(&mut v, 2, "b", None));
        assert_eq!(order(&v), [(1, "a".into()), (3, "a".into()), (4, "b".into()), (2, "b".into())]);
        assert!(move_session(&mut v, 4, "", None));
        assert_eq!(v.last().map(|s| (s.id, s.folder.as_str())), Some((4, "")));
        assert!(!move_session(&mut v, 3, "a", Some(3)));
        assert!(!move_session(&mut v, 99, "a", None));
    }

    #[test]
    fn search_bar_filters_then_falls_back_to_quick_connect() {
        let mk = |name: &str, host: &str, folder: &str| Session {
            name: name.into(),
            host: host.into(),
            username: "root".into(),
            folder: folder.into(),
            ..Default::default()
        };
        let v = vec![mk("web2", "10.0.0.2", "Prod"), mk("web1", "10.0.0.1", ""), mk("db", "10.0.0.3", "Prod")];
        assert_eq!(search(&v, ""), vec![1, 0, 2], "sidebar order: root first, then folders");
        assert_eq!(search(&v, "PROD"), vec![0, 2], "folder names match");
        assert_eq!(enter_target(&v, "web"), Some(1), "top result");
        assert_eq!(enter_target(&v, "web2"), Some(0), "exact name");
        assert_eq!(enter_target(&v, "10.0.0.3"), Some(2), "exact host");
        // Not saved: these must stay quick connects, not open a similar session.
        assert_eq!(enter_target(&v, "root@10.0.0.2:2222"), None);
        assert_eq!(enter_target(&v, "newhost"), None);
        assert_eq!(enter_target(&v, "  "), None);
        assert_eq!(quick_connect("newhost").unwrap().host, "newhost");
    }

    #[test]
    fn ssh_command_has_control_master_and_options() {
        let s = Session {
            host: "h".into(),
            username: "u".into(),
            port: 2200,
            compression: true,
            private_key: "~/.ssh/k".into(),
            command: "htop".into(),
            ..Default::default()
        };
        let Launch::Terminal { program, args, ssh } = build(&s, "/bin/sh", 7) else { panic!() };
        assert_eq!(program, "ssh");
        assert!(args.iter().any(|a| a == "ControlMaster=auto"));
        assert!(args.windows(2).any(|w| w == ["-p", "2200"]));
        assert!(args.contains(&"-X".into()) && args.contains(&"-C".into()) && args.contains(&"-t".into()));
        assert_eq!(args[args.len() - 2..], ["u@h".to_string(), "htop".to_string()]);
        assert_eq!(ssh.unwrap().destination, "u@h");
    }

    #[test]
    fn tunnel_args_local_forward() {
        let t = Tunnel {
            kind: TunnelKind::Local,
            local_port: 8080,
            remote_host: "db".into(),
            remote_port: 5432,
            ssh_host: "gw".into(),
            ssh_user: "me".into(),
            ssh_port: 22,
            ..Default::default()
        };
        let a = tunnel_args(&t);
        assert!(a.windows(2).any(|w| w == ["-L", "8080:db:5432"]));
        assert_eq!(a.last().unwrap(), "me@gw");
    }
}

#[cfg(test)]
mod client_tests {
    use super::*;

    #[test]
    fn rdp_runs_in_terminal_with_freerdp_args() {
        let s = Session { kind: SessionType::Rdp, host: "win".into(), port: 3389, username: "bob ".into(), domain: "CORP".into(), resolution: "1920x1080".into(), ..Default::default() };
        let Launch::Terminal { program, args, .. } = build(&s, "/bin/sh", 1) else { panic!("RDP should run in a terminal tab") };
        assert!(clients(SessionType::Rdp).contains(&program.as_str()));
        assert_eq!(args[..6], ["/v:win:3389", "/u:bob", "/d:CORP", "/auth-pkg-list:!kerberos", "/w:1920", "/h:1080"].map(String::from));
    }
}
