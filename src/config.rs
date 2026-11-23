//! Persistent settings, bookmarked sessions, macros and tunnels.

use crate::theme::Scheme;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SessionType {
    #[default]
    Ssh,
    Telnet,
    Rsh,
    Xdmcp,
    Rdp,
    Vnc,
    Ftp,
    Sftp,
    Serial,
    File,
    Shell,
    Browser,
    Mosh,
}

impl SessionType {
    pub const ALL: [SessionType; 13] = [
        SessionType::Ssh,
        SessionType::Telnet,
        SessionType::Rsh,
        SessionType::Xdmcp,
        SessionType::Rdp,
        SessionType::Vnc,
        SessionType::Ftp,
        SessionType::Sftp,
        SessionType::Serial,
        SessionType::File,
        SessionType::Shell,
        SessionType::Browser,
        SessionType::Mosh,
    ];

    pub fn label(self) -> &'static str {
        match self {
            SessionType::Ssh => "SSH",
            SessionType::Telnet => "Telnet",
            SessionType::Rsh => "Rsh",
            SessionType::Xdmcp => "Xdmcp",
            SessionType::Rdp => "RDP",
            SessionType::Vnc => "VNC",
            SessionType::Ftp => "FTP",
            SessionType::Sftp => "SFTP",
            SessionType::Serial => "Serial",
            SessionType::File => "File",
            SessionType::Shell => "Shell",
            SessionType::Browser => "Browser",
            SessionType::Mosh => "Mosh",
        }
    }

    pub fn icon(self) -> &'static str {
        match self {
            SessionType::Ssh => "🔐",
            SessionType::Telnet => "📞",
            SessionType::Rsh => "🐚",
            SessionType::Xdmcp => "🖧",
            SessionType::Rdp => "🖥",
            SessionType::Vnc => "📺",
            SessionType::Ftp => "📂",
            SessionType::Sftp => "🗄",
            SessionType::Serial => "🔌",
            SessionType::File => "📄",
            SessionType::Shell => "💻",
            SessionType::Browser => "🌐",
            SessionType::Mosh => "📡",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            SessionType::Ssh | SessionType::Sftp | SessionType::Mosh => 22,
            SessionType::Telnet => 23,
            SessionType::Rsh => 513,
            SessionType::Xdmcp => 177,
            SessionType::Rdp => 3389,
            SessionType::Vnc => 5900,
            SessionType::Ftp => 21,
            _ => 0,
        }
    }

    /// Whether this session runs inside an embedded terminal tab.
    pub fn is_terminal(self) -> bool {
        !matches!(
            self,
            SessionType::Rdp | SessionType::Vnc | SessionType::Xdmcp | SessionType::File | SessionType::Browser
        )
    }

    pub fn needs_host(self) -> bool {
        !matches!(self, SessionType::Shell | SessionType::Serial | SessionType::File)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Session {
    pub id: u64,
    pub name: String,
    pub folder: String,
    pub kind: SessionType,
    pub host: String,
    pub port: u16,
    pub username: String,
    /// Windows domain (RDP)
    pub domain: String,
    /// Allow Kerberos for RDP (otherwise NTLM only)
    pub rdp_kerberos: bool,
    /// Named credential from the password vault (username + password).
    pub credential: String,
    /// Forward the SSH agent (-A).
    pub agent_forward: bool,
    /// Proxy for SSH/SFTP: None, Socks4, Socks5 or Http (MobaXterm's proxy types).
    pub proxy_kind: ProxyKind,
    pub proxy_host: String,
    pub proxy_port: u16,
    /// Proxy login; its password is in the vault (protocol "Proxy", label `host:port`).
    pub proxy_user: String,
    // SSH
    pub x11: bool,
    pub compression: bool,
    pub private_key: String,
    pub command: String,
    pub keep_open: bool,
    pub jump_host: String,
    pub sftp_browser: bool,
    pub remote_monitoring: bool,
    pub extra_args: String,
    // Serial
    pub serial_device: String,
    pub baud: u32,
    pub data_bits: u8,
    pub stop_bits: u8,
    pub parity: String,
    pub flow: String,
    // RDP / VNC
    pub resolution: String,
    pub fullscreen: bool,
    pub view_only: bool,
    // FTP
    pub passive: bool,
    // Shell
    pub shell: String,
    pub startup_dir: String,
    // File / Browser
    pub target: String,
    // Terminal overrides
    pub scheme: Option<Scheme>,
    pub font_size: Option<f32>,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            id: 0,
            name: String::new(),
            folder: String::new(),
            kind: SessionType::Ssh,
            host: String::new(),
            port: 22,
            username: String::new(),
            domain: String::new(),
            rdp_kerberos: false,
            credential: String::new(),
            agent_forward: false,
            proxy_kind: ProxyKind::None,
            proxy_host: String::new(),
            proxy_port: 1080,
            proxy_user: String::new(),
            x11: true,
            compression: false,
            private_key: String::new(),
            command: String::new(),
            keep_open: false,
            jump_host: String::new(),
            sftp_browser: true,
            remote_monitoring: true,
            extra_args: String::new(),
            serial_device: "/dev/ttyUSB0".into(),
            baud: 115200,
            data_bits: 8,
            stop_bits: 1,
            parity: "None".into(),
            flow: "None".into(),
            resolution: "Fit to terminal".into(),
            fullscreen: false,
            view_only: false,
            passive: true,
            shell: String::new(),
            startup_dir: String::new(),
            target: String::new(),
            scheme: None,
            font_size: None,
        }
    }
}

impl Session {
    pub fn display_name(&self) -> String {
        if !self.name.is_empty() {
            return self.name.clone();
        }
        match self.kind {
            SessionType::Shell => "Local terminal".into(),
            SessionType::Serial => format!("{} ({})", self.serial_device, self.baud),
            SessionType::File | SessionType::Browser => self.target.clone(),
            _ if self.username.trim().is_empty() => self.host.trim().to_string(),
            _ => format!("{}@{}", self.username.trim(), self.host.trim()),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Macro {
    pub name: String,
    /// Text sent to the terminal. `\n` is sent as Enter.
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ProxyKind {
    #[default]
    None,
    Socks4,
    Socks5,
    Http,
    /// A `vless://` link run through Xray (toolbar proxy only).
    Xray,
}

impl ProxyKind {
    pub const ALL: [ProxyKind; 4] = [ProxyKind::None, ProxyKind::Socks4, ProxyKind::Socks5, ProxyKind::Http];
    pub fn label(self) -> &'static str {
        match self {
            ProxyKind::None => "No proxy",
            ProxyKind::Socks4 => "SOCKS4",
            ProxyKind::Socks5 => "SOCKS5",
            ProxyKind::Http => "HTTP CONNECT",
            ProxyKind::Xray => "VLESS link (Xray)",
        }
    }
    /// Argument for `rustxterm --proxy-connect`.
    pub fn arg(self) -> &'static str {
        match self {
            ProxyKind::None => "none",
            ProxyKind::Socks4 => "socks4",
            ProxyKind::Socks5 => "socks5",
            ProxyKind::Http => "http",
            ProxyKind::Xray => "xray",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct GlobalProxy {
    pub enabled: bool,
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub user: String,
}

impl Default for GlobalProxy {
    fn default() -> Self {
        Self { enabled: false, kind: ProxyKind::Socks5, host: String::new(), port: 1080, user: String::new() }
    }
}

impl GlobalProxy {
    pub fn configured(&self) -> bool {
        // a VLESS link lives in the vault; it is checked when connecting
        self.kind == ProxyKind::Xray || (self.kind != ProxyKind::None && !self.host.trim().is_empty())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TunnelKind {
    #[default]
    Local,
    Remote,
    Dynamic,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Tunnel {
    pub name: String,
    pub kind: TunnelKind,
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
    pub ssh_host: String,
    pub ssh_user: String,
    pub ssh_port: u16,
    pub private_key: String,
    pub autostart: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PasswordPolicy {
    Always,
    Never,
    #[default]
    Ask,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CursorStyle {
    #[default]
    Block,
    Underline,
    Beam,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub scheme: Scheme,
    pub font_size: f32,
    pub cursor: CursorStyle,
    pub cursor_blink: bool,
    pub scrollback: usize,
    pub default_shell: String,
    pub paste_on_right_click: bool,
    pub copy_on_select: bool,
    pub bold_as_bright: bool,
    pub show_sidebar: bool,
    pub show_toolbar: bool,
    pub start_local_terminal: bool,
    pub syntax_highlight: bool,
    /// Whole-UI zoom factor (1.2 = 120%).
    pub ui_zoom: f32,
    pub password_policy: PasswordPolicy,
    pub save_passphrases: bool,
    pub master_prompt_startup: bool,
    /// Take colors, cursor, font, scrollback, key bindings, shell and opacity
    /// from ~/.config/alacritty/alacritty.toml.
    pub use_alacritty: bool,
    /// Honour Alacritty's `window.opacity` (desktop shows through the terminal).
    pub transparent_terminal: bool,
    /// Toolbar proxy, used for SSH/SFTP servers in Iran that have no proxy of their own.
    pub proxy: GlobalProxy,
    /// Effective values computed at runtime (not saved).
    #[serde(skip)]
    pub runtime: Runtime,
}

/// Per-frame terminal style derived from settings + Alacritty config.
#[derive(Clone, Debug)]
pub struct Runtime {
    pub pad: (f32, f32),
    pub blink_ms: u64,
    /// Stop blinking after this many idle seconds (0 = never).
    pub blink_timeout_s: u64,
    pub bindings: Vec<crate::alacritty::Binding>,
}

impl Default for Runtime {
    fn default() -> Self {
        Self { pad: (4.0, 4.0), blink_ms: 530, blink_timeout_s: 0, bindings: vec![] }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            scheme: Scheme::ZedOled,
            font_size: 14.0,
            cursor: CursorStyle::Block,
            cursor_blink: true,
            scrollback: 10000,
            default_shell: std::env::var("SHELL").unwrap_or_else(|_| "/bin/bash".into()),
            paste_on_right_click: false,
            copy_on_select: true,
            bold_as_bright: true,
            show_sidebar: true,
            show_toolbar: true,
            start_local_terminal: false,
            syntax_highlight: true,
            ui_zoom: 1.2,
            password_policy: PasswordPolicy::Ask,
            save_passphrases: true,
            master_prompt_startup: false,
            use_alacritty: true,
            transparent_terminal: false,
            proxy: GlobalProxy::default(),
            runtime: Runtime::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Config {
    pub settings: Settings,
    pub sessions: Vec<Session>,
    pub macros: Vec<Macro>,
    pub tunnels: Vec<Tunnel>,
    pub recent: Vec<u64>,
    pub next_id: u64,
}

impl Config {
    pub fn dir() -> PathBuf {
        dirs::config_dir().unwrap_or_else(|| PathBuf::from(".")).join("rustxterm")
    }

    fn path() -> PathBuf {
        Self::dir().join("rustxterm.toml")
    }

    pub fn load() -> Self {
        let mut cfg: Config = std::fs::read_to_string(Self::path())
            .ok()
            .and_then(|s| toml::from_str(&s).ok())
            .unwrap_or_default();
        if cfg.macros.is_empty() {
            cfg.macros = vec![
                Macro { name: "System info".into(), text: "uname -a && uptime\n".into() },
                Macro { name: "Disk usage".into(), text: "df -h\n".into() },
                Macro { name: "Top processes".into(), text: "ps aux --sort=-%cpu | head -15\n".into() },
            ];
        }
        cfg
    }

    pub fn save(&self) {
        let _ = std::fs::create_dir_all(Self::dir());
        if let Ok(s) = toml::to_string_pretty(self) {
            let _ = std::fs::write(Self::path(), s);
        }
    }

    pub fn alloc_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    pub fn push_recent(&mut self, id: u64) {
        self.recent.retain(|r| *r != id);
        self.recent.insert(0, id);
        self.recent.truncate(12);
    }
}
