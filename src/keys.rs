//! SSH key manager — RustXterm's take on MobaKeyGen (key generator) and
//! MobAgent (SSH agent): list ~/.ssh keys, generate keys, change passphrases,
//! install public keys on servers and manage the keys loaded in the agent.

use crate::theme;
use crate::vault::{EntryKind, Vault};
use egui::{Align2, RichText, Vec2};
use ssh_key::rand_core::OsRng;
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, LineEnding, PrivateKey, PublicKey};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Mutex;

// ------------------------------------------------------------------ agent

/// Agent started by RustXterm when the desktop session has none (like MobAgent).
static OWN_AGENT: Mutex<Option<(String, Child)>> = Mutex::new(None);

/// Socket of the SSH agent terminals should use.
pub fn agent_sock() -> Option<String> {
    if let Some((s, _)) = OWN_AGENT.lock().unwrap().as_ref() {
        return Some(s.clone());
    }
    std::env::var("SSH_AUTH_SOCK").ok().filter(|s| Path::new(s).exists())
}

/// Make sure an agent is reachable, starting a private one if needed.
pub fn ensure_agent() -> Result<String, String> {
    if let Some(s) = agent_sock() {
        return Ok(s);
    }
    let dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let sock = dir.join(format!("rustxterm-agent-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock);
    let mut cmd = Command::new("ssh-agent");
    // Make the agent exit together with RustXterm, even if we crash or are killed.
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
            Ok(())
        });
    }
    let child = cmd
        .arg("-D")
        .arg("-a")
        .arg(&sock)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("ssh-agent: {e}"))?;
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let s = sock.display().to_string();
    *OWN_AGENT.lock().unwrap() = Some((s.clone(), child));
    Ok(s)
}

pub fn stop_own_agent() {
    if let Some((s, mut c)) = OWN_AGENT.lock().unwrap().take() {
        let _ = c.kill();
        let _ = std::fs::remove_file(s);
    }
}

fn ssh_add(args: &[&str], passphrase: Option<&str>) -> Result<String, String> {
    let sock = ensure_agent()?;
    let mut c = Command::new("ssh-add");
    c.args(args).env("SSH_AUTH_SOCK", &sock).stdin(Stdio::null());
    if let Some(p) = passphrase {
        // ssh-add asks our --askpass helper, which prints this value.
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        let nonce: u64 = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
        let marker = dir.join(format!("rustxterm-askpass-{}-{nonce}", std::process::id()));
        c.env("SSH_ASKPASS", exe)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("RUSTXTERM_ASKPASS", p)
            .env("RUSTXTERM_ASKPASS_ONCE", &marker);
        let out = c.output().map_err(|e| format!("ssh-add: {e}"));
        let _ = std::fs::remove_file(&marker);
        let out = out?;
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        return if out.status.success() { Ok(text) } else { Err(text.trim().to_string()) };
    } else {
        c.env("SSH_ASKPASS_REQUIRE", "never");
    }
    let out = c.output().map_err(|e| format!("ssh-add: {e}"))?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if out.status.success() {
        Ok(text)
    } else {
        Err(text.trim().to_string())
    }
}

/// Load a key into the agent, using the vault for its passphrase when known.
pub fn agent_add(path: &Path, passphrase: Option<&str>) -> Result<(), String> {
    ssh_add(&[&path.display().to_string()], passphrase).map(|_| ())
}

// ------------------------------------------------------------------ key inventory

#[derive(Clone, Debug)]
pub struct KeyInfo {
    pub path: PathBuf,
    pub algo: String,
    pub bits: Option<usize>,
    pub comment: String,
    pub fingerprint: String,
    /// None = could not parse (e.g. legacy PEM format).
    pub encrypted: Option<bool>,
    pub public: String,
}

fn bits(pk: &PublicKey) -> Option<usize> {
    match pk.algorithm() {
        Algorithm::Ed25519 => Some(256),
        Algorithm::Ecdsa { curve } => Some(match curve {
            EcdsaCurve::NistP256 => 256,
            EcdsaCurve::NistP384 => 384,
            EcdsaCurve::NistP521 => 521,
        }),
        Algorithm::Rsa { .. } => pk.key_data().rsa().and_then(|k| k.n.as_positive_bytes()).map(|b| b.len() * 8),
        _ => None,
    }
}

pub fn ssh_dir() -> PathBuf {
    dirs::home_dir().unwrap_or_default().join(".ssh")
}

pub fn scan() -> Vec<KeyInfo> {
    let mut v = vec![];
    let Ok(rd) = std::fs::read_dir(ssh_dir()) else { return v };
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().is_none_or(|x| x != "pub") {
            continue;
        }
        let private = p.with_extension("");
        if !private.is_file() {
            continue;
        }
        let Ok(pk) = PublicKey::read_openssh_file(&p) else { continue };
        v.push(KeyInfo {
            algo: pk.algorithm().as_str().to_string(),
            bits: bits(&pk),
            comment: pk.comment().to_string(),
            fingerprint: pk.fingerprint(HashAlg::Sha256).to_string(),
            encrypted: PrivateKey::read_openssh_file(&private).ok().map(|k| k.is_encrypted()),
            public: pk.to_openssh().unwrap_or_default(),
            path: private,
        });
    }
    v.sort_by(|a, b| a.path.cmp(&b.path));
    v
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyType {
    Ed25519,
    Rsa3072,
    Rsa4096,
    EcdsaP256,
}

impl KeyType {
    const ALL: [KeyType; 4] = [KeyType::Ed25519, KeyType::Rsa4096, KeyType::Rsa3072, KeyType::EcdsaP256];
    fn label(self) -> &'static str {
        match self {
            KeyType::Ed25519 => "Ed25519 (recommended)",
            KeyType::Rsa3072 => "RSA 3072",
            KeyType::Rsa4096 => "RSA 4096",
            KeyType::EcdsaP256 => "ECDSA P-256",
        }
    }
    fn file(self) -> &'static str {
        match self {
            KeyType::Ed25519 => "id_ed25519",
            KeyType::Rsa3072 | KeyType::Rsa4096 => "id_rsa",
            KeyType::EcdsaP256 => "id_ecdsa",
        }
    }
}

/// Generate a key pair and write `path` (0600) and `path.pub`.
pub fn generate(t: KeyType, comment: &str, passphrase: &str, path: &Path) -> Result<KeyInfo, String> {
    let mut rng = OsRng;
    let e = |e: ssh_key::Error| e.to_string();
    let mut key = match t {
        KeyType::Ed25519 => PrivateKey::random(&mut rng, Algorithm::Ed25519).map_err(e)?,
        KeyType::EcdsaP256 => PrivateKey::random(&mut rng, Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 }).map_err(e)?,
        KeyType::Rsa3072 | KeyType::Rsa4096 => {
            let bits = if t == KeyType::Rsa3072 { 3072 } else { 4096 };
            PrivateKey::from(ssh_key::private::RsaKeypair::random(&mut rng, bits).map_err(e)?)
        }
    };
    key.set_comment(comment);
    // Take the public half now: once encrypted, the comment lives in the encrypted section.
    let pk = key.public_key().clone();
    let key = if passphrase.is_empty() { key } else { key.encrypt(&mut rng, passphrase).map_err(e)? };
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
    }
    key.write_openssh_file(path, LineEnding::LF).map_err(e)?;
    let pub_path = PathBuf::from(format!("{}.pub", path.display()));
    pk.write_openssh_file(&pub_path).map_err(e)?;
    Ok(KeyInfo {
        path: path.to_path_buf(),
        algo: pk.algorithm().as_str().into(),
        bits: bits(&pk),
        comment: comment.into(),
        fingerprint: pk.fingerprint(HashAlg::Sha256).to_string(),
        encrypted: Some(!passphrase.is_empty()),
        public: pk.to_openssh().unwrap_or_default(),
    })
}

/// Re-encrypt a private key with a new passphrase (empty = no passphrase).
pub fn change_passphrase(path: &Path, old: &str, new: &str) -> Result<(), String> {
    let key = PrivateKey::read_openssh_file(path).map_err(|e| format!("Cannot read key (only OpenSSH format is supported): {e}"))?;
    let plain = if key.is_encrypted() { key.decrypt(old).map_err(|_| "Wrong current passphrase".to_string())? } else { key };
    let out = if new.is_empty() { plain } else { plain.encrypt(&mut OsRng, new).map_err(|e| e.to_string())? };
    let tmp = path.with_extension("rxtmp");
    out.write_openssh_file(&tmp, LineEnding::LF).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

// ------------------------------------------------------------------ UI

/// Things the key manager asks the main window to do.
pub enum KeyAction {
    /// Run `program args` in a terminal tab; auth watch uses `user@host:port` over SSH.
    Terminal { title: String, program: String, args: Vec<String>, host: String, port: u16, user: String },
    Toast(String, bool),
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Keys,
    Generate,
    Agent,
}

struct ChangePass {
    path: PathBuf,
    encrypted: bool,
    old: String,
    new: String,
    new2: String,
    remember: bool,
    err: Option<String>,
}

struct Install {
    path: PathBuf,
    target: String,
}

struct AddAgent {
    path: PathBuf,
    pass: String,
    remember: bool,
    err: Option<String>,
}

pub struct KeyManager {
    pub open: bool,
    tab: Tab,
    keys: Vec<KeyInfo>,
    selected: Option<usize>,
    gen_type: KeyType,
    gen_comment: String,
    gen_path: String,
    gen_pass: String,
    gen_pass2: String,
    gen_remember: bool,
    gen_rx: Option<Receiver<Result<KeyInfo, String>>>,
    gen_result: Option<KeyInfo>,
    gen_err: Option<String>,
    change: Option<ChangePass>,
    install: Option<Install>,
    add: Option<AddAgent>,
    agent_lines: Vec<String>,
    agent_err: Option<String>,
}

fn default_comment() -> String {
    let user = std::env::var("USER").unwrap_or_else(|_| "user".into());
    let host = std::fs::read_to_string("/etc/hostname").map(|h| h.trim().to_string()).unwrap_or_else(|_| "localhost".into());
    format!("{user}@{host}")
}

impl Default for KeyManager {
    fn default() -> Self {
        Self {
            open: false,
            tab: Tab::Keys,
            keys: vec![],
            selected: None,
            gen_type: KeyType::Ed25519,
            gen_comment: default_comment(),
            gen_path: String::new(),
            gen_pass: String::new(),
            gen_pass2: String::new(),
            gen_remember: true,
            gen_rx: None,
            gen_result: None,
            gen_err: None,
            change: None,
            install: None,
            add: None,
            agent_lines: vec![],
            agent_err: None,
        }
    }
}

impl KeyManager {
    pub fn show(&mut self) {
        self.open = true;
        self.refresh();
    }

    pub fn show_generator(&mut self) {
        self.show();
        self.tab = Tab::Generate;
    }

    pub fn modal_open(&self) -> bool {
        self.change.is_some() || self.install.is_some() || self.add.is_some()
    }

    /// Esc: close the topmost key-manager dialog or the window itself.
    pub fn close_top(&mut self) -> bool {
        if self.change.take().is_some() || self.install.take().is_some() || self.add.take().is_some() {
            true
        } else if self.open {
            self.open = false;
            true
        } else {
            false
        }
    }

    fn refresh(&mut self) {
        self.keys = scan();
        self.selected = self.selected.filter(|i| *i < self.keys.len());
        self.refresh_agent();
    }

    fn refresh_agent(&mut self) {
        match ssh_add(&["-l"], None) {
            Ok(t) => {
                self.agent_lines = t.lines().map(str::to_string).collect();
                self.agent_err = None;
            }
            Err(e) if e.contains("no identities") => {
                self.agent_lines.clear();
                self.agent_err = None;
            }
            Err(e) => {
                self.agent_lines.clear();
                self.agent_err = Some(e);
            }
        }
    }

    fn default_gen_path(&self) -> String {
        let base = ssh_dir().join(self.gen_type.file());
        let mut p = base.clone();
        let mut n = 2;
        while p.exists() {
            p = PathBuf::from(format!("{}_{n}", base.display()));
            n += 1;
        }
        p.display().to_string()
    }

    /// Add a key to the agent, asking for its passphrase if needed.
    fn add_to_agent(&mut self, k: &KeyInfo, vault: &mut Vault) -> Option<KeyAction> {
        let path_s = k.path.display().to_string();
        if k.encrypted == Some(true) {
            match vault.get(EntryKind::Passphrase, "", &path_s, "") {
                Ok(Some(p)) => return Some(self.finish_add(&k.path, Some(&p))),
                _ => {
                    self.add = Some(AddAgent { path: k.path.clone(), pass: String::new(), remember: true, err: None });
                    return None;
                }
            }
        }
        Some(self.finish_add(&k.path, None))
    }

    fn finish_add(&mut self, path: &Path, pass: Option<&str>) -> KeyAction {
        let r = agent_add(path, pass);
        self.refresh_agent();
        match r {
            Ok(()) => KeyAction::Toast(format!("Added {} to the SSH agent", path.display()), false),
            Err(e) => KeyAction::Toast(format!("ssh-add failed: {e}"), true),
        }
    }

    /// `sessions`: (display name, user, host, port) of saved SSH sessions for "install on server".
    pub fn ui(&mut self, ctx: &egui::Context, vault: &mut Vault, sessions: &[(String, String, String, u16)]) -> Vec<KeyAction> {
        let mut actions = vec![];
        if let Some(rx) = &self.gen_rx {
            if let Ok(r) = rx.try_recv() {
                self.gen_rx = None;
                match r {
                    Ok(k) => {
                        if self.gen_remember && !self.gen_pass.is_empty() {
                            if let Err(e) = vault.put(EntryKind::Passphrase, "SSH key", &k.path.display().to_string(), "", &self.gen_pass) {
                                actions.push(KeyAction::Toast(format!("Key created, but passphrase not saved: {e}"), true));
                            }
                        }
                        self.gen_pass.clear();
                        self.gen_pass2.clear();
                        self.gen_path.clear();
                        self.gen_result = Some(k);
                        self.keys = scan();
                    }
                    Err(e) => self.gen_err = Some(e),
                }
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(100));
            }
        }
        if !self.open {
            return actions;
        }
        let mut open = true;
        egui::Window::new("🗝 SSH keys & agent").open(&mut open).default_width(720.0).collapsible(false).show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Keys, "🗝 My keys");
                ui.selectable_value(&mut self.tab, Tab::Generate, "✨ Generate new key");
                ui.selectable_value(&mut self.tab, Tab::Agent, "🕵 SSH agent");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("🔄").on_hover_text("Refresh").clicked() {
                        self.refresh();
                    }
                });
            });
            ui.separator();
            match self.tab {
                Tab::Keys => self.keys_tab(ui, vault, &mut actions),
                Tab::Generate => self.generate_tab(ui),
                Tab::Agent => self.agent_tab(ui, vault, &mut actions),
            }
        });
        if !open {
            self.open = false;
        }
        self.dialogs(ctx, vault, sessions, &mut actions);
        actions
    }

    fn keys_tab(&mut self, ui: &mut egui::Ui, vault: &mut Vault, actions: &mut Vec<KeyAction>) {
        ui.label(RichText::new(format!("Keys in {}", ssh_dir().display())).color(theme::TEXT_DIM).small());
        egui::ScrollArea::vertical().max_height(260.0).auto_shrink([false, true]).show(ui, |ui| {
            egui::Grid::new("keys").striped(true).num_columns(5).spacing([14.0, 6.0]).show(ui, |ui| {
                for h in ["File", "Type", "Bits", "Comment", "Protection"] {
                    ui.label(RichText::new(h).strong().color(theme::ACCENT));
                }
                ui.end_row();
                for (i, k) in self.keys.iter().enumerate() {
                    let name = k.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    if ui.add(egui::Button::selectable(self.selected == Some(i), format!("🗝 {name}"))).on_hover_text(&k.fingerprint).clicked() {
                        self.selected = Some(i);
                    }
                    ui.label(&k.algo);
                    ui.label(k.bits.map(|b| b.to_string()).unwrap_or_default());
                    ui.label(&k.comment);
                    let saved = vault.contains(EntryKind::Passphrase, "", &k.path.display().to_string(), "");
                    match k.encrypted {
                        Some(true) if saved => ui.label(RichText::new("🔒 passphrase (saved)").color(theme::GREEN)),
                        Some(true) => ui.label(RichText::new("🔒 passphrase").color(theme::GREEN)),
                        Some(false) => ui.label(RichText::new("⚠ no passphrase").color(theme::ORANGE)),
                        None => ui.label(RichText::new("? legacy format").color(theme::TEXT_DIM)),
                    };
                    ui.end_row();
                }
            });
            if self.keys.is_empty() {
                ui.label(RichText::new("No key pairs found. Use “Generate new key”.").color(theme::TEXT_DIM));
            }
        });
        ui.separator();
        let Some(k) = self.selected.and_then(|i| self.keys.get(i)).cloned() else {
            ui.label(RichText::new("Select a key to see its actions.").color(theme::TEXT_DIM));
            return;
        };
        ui.horizontal(|ui| {
            ui.label(RichText::new("Fingerprint").strong());
            ui.monospace(&k.fingerprint);
        });
        ui.add(egui::TextEdit::multiline(&mut k.public.as_str()).font(egui::TextStyle::Monospace).desired_rows(3).desired_width(f32::INFINITY));
        ui.horizontal_wrapped(|ui| {
            if ui.button("📋 Copy public key").clicked() {
                ui.ctx().copy_text(k.public.clone());
                actions.push(KeyAction::Toast("Public key copied to clipboard".into(), false));
            }
            if ui.button("🚀 Install on server…").clicked() {
                self.install = Some(Install { path: k.path.clone(), target: String::new() });
            }
            if ui.add_enabled(k.encrypted.is_some(), egui::Button::new("🔑 Change passphrase…")).clicked() {
                self.change = Some(ChangePass {
                    path: k.path.clone(),
                    encrypted: k.encrypted == Some(true),
                    old: String::new(),
                    new: String::new(),
                    new2: String::new(),
                    remember: true,
                    err: None,
                });
            }
            if ui.button("➕ Add to agent").clicked() {
                if let Some(a) = self.add_to_agent(&k, vault) {
                    actions.push(a);
                }
            }
            if ui.button("📂 Open folder").clicked() {
                let _ = Command::new("xdg-open").arg(ssh_dir()).spawn();
            }
        });
    }

    fn generate_tab(&mut self, ui: &mut egui::Ui) {
        if self.gen_path.is_empty() {
            self.gen_path = self.default_gen_path();
        }
        egui::Grid::new("gen").num_columns(2).spacing([14.0, 8.0]).show(ui, |ui| {
            ui.label("Type of key");
            ui.horizontal(|ui| {
                for t in KeyType::ALL {
                    if ui.radio(self.gen_type == t, t.label()).clicked() && self.gen_type != t {
                        self.gen_type = t;
                        self.gen_path = self.default_gen_path();
                    }
                }
            });
            ui.end_row();
            ui.label("Comment");
            ui.add(egui::TextEdit::singleline(&mut self.gen_comment).desired_width(320.0));
            ui.end_row();
            ui.label("Save private key as");
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.gen_path).desired_width(320.0));
                if ui.button("…").clicked() {
                    if let Some(p) = rfd::FileDialog::new().set_directory(ssh_dir()).set_file_name(self.gen_type.file()).save_file() {
                        self.gen_path = p.display().to_string();
                    }
                }
            });
            ui.end_row();
            ui.label("Key passphrase");
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.gen_pass).password(true).desired_width(220.0));
                ui.label(RichText::new("optional, recommended").small().color(theme::TEXT_DIM));
            });
            ui.end_row();
            ui.label("Confirm passphrase");
            ui.add(egui::TextEdit::singleline(&mut self.gen_pass2).password(true).desired_width(220.0));
            ui.end_row();
            ui.label("");
            ui.checkbox(&mut self.gen_remember, "Remember passphrase in the password vault");
            ui.end_row();
        });
        let exists = Path::new(&self.gen_path).exists();
        let mismatch = self.gen_pass != self.gen_pass2;
        if exists {
            ui.colored_label(theme::ORANGE, "⚠ A file with this name already exists — choose another name.");
        }
        if mismatch {
            ui.colored_label(theme::ORANGE, "Passphrases do not match.");
        }
        ui.horizontal(|ui| {
            let busy = self.gen_rx.is_some();
            if ui.add_enabled(!busy && !exists && !mismatch && !self.gen_path.trim().is_empty(), egui::Button::new("✨ Generate")).clicked() {
                let (tx, rx) = channel();
                let (t, c, p, path) = (self.gen_type, self.gen_comment.clone(), self.gen_pass.clone(), PathBuf::from(self.gen_path.trim()));
                std::thread::spawn(move || {
                    let _ = tx.send(generate(t, &c, &p, &path));
                });
                self.gen_rx = Some(rx);
                self.gen_err = None;
                self.gen_result = None;
            }
            if busy {
                ui.spinner();
                ui.label("Generating key…");
            }
        });
        if let Some(e) = &self.gen_err {
            ui.colored_label(theme::RED, e);
        }
        if let Some(k) = &self.gen_result {
            ui.separator();
            ui.colored_label(theme::GREEN, format!("✔ Created {} ({})", k.path.display(), k.fingerprint));
            ui.label("Public key (paste into ~/.ssh/authorized_keys on the server, or use “Install on server” in My keys):");
            ui.add(egui::TextEdit::multiline(&mut k.public.as_str()).font(egui::TextStyle::Monospace).desired_rows(3).desired_width(f32::INFINITY));
            if ui.button("📋 Copy public key").clicked() {
                ui.ctx().copy_text(k.public.clone());
            }
        }
    }

    fn agent_tab(&mut self, ui: &mut egui::Ui, vault: &mut Vault, actions: &mut Vec<KeyAction>) {
        let own = OWN_AGENT.lock().unwrap().is_some();
        match agent_sock() {
            Some(s) => ui.label(RichText::new(format!("● Agent: {s}{}", if own { "  (started by RustXterm)" } else { "" })).color(theme::GREEN)),
            None => ui.label(RichText::new("● No SSH agent running — RustXterm will start one when needed").color(theme::ORANGE)),
        };
        if let Some(e) = &self.agent_err {
            ui.colored_label(theme::RED, e);
        }
        ui.label(RichText::new("Keys currently loaded in the agent").strong());
        egui::Frame::new().fill(theme::BG).corner_radius(4).inner_margin(6).show(ui, |ui| {
            ui.set_width(ui.available_width());
            if self.agent_lines.is_empty() {
                ui.label(RichText::new("(no keys loaded)").color(theme::TEXT_DIM));
            }
            for l in &self.agent_lines {
                ui.monospace(l);
            }
        });
        ui.horizontal_wrapped(|ui| {
            for k in self.keys.clone() {
                let name = k.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                let loaded = self.agent_lines.iter().any(|l| l.contains(&k.fingerprint));
                if loaded {
                    if ui.button(format!("➖ {name}")).on_hover_text("Remove from agent").clicked() {
                        let r = ssh_add(&["-d", &format!("{}.pub", k.path.display())], None);
                        if let Err(e) = r {
                            actions.push(KeyAction::Toast(e, true));
                        }
                        self.refresh_agent();
                    }
                } else if ui.button(format!("➕ {name}")).on_hover_text("Load into agent").clicked() {
                    if let Some(a) = self.add_to_agent(&k, vault) {
                        actions.push(a);
                    }
                }
            }
        });
        ui.horizontal(|ui| {
            if ui.button("🗑 Remove all keys from agent").clicked() {
                if let Err(e) = ssh_add(&["-D"], None) {
                    actions.push(KeyAction::Toast(e, true));
                }
                self.refresh_agent();
            }
            if ui.button("🔄 Refresh").clicked() {
                self.refresh_agent();
            }
        });
        ui.label(
            RichText::new("Sessions use the agent automatically. Enable “Forward SSH agent” in a session's advanced SSH settings to use these keys on the remote host.")
                .small()
                .color(theme::TEXT_DIM),
        );
    }

    fn dialogs(&mut self, ctx: &egui::Context, vault: &mut Vault, sessions: &[(String, String, String, u16)], actions: &mut Vec<KeyAction>) {
        if let Some(c) = &mut self.change {
            let mut done = None;
            egui::Window::new("Change key passphrase").collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
                ui.label(RichText::new(c.path.display().to_string()).monospace());
                egui::Grid::new("cp").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                    if c.encrypted {
                        ui.label("Current passphrase");
                        ui.add(egui::TextEdit::singleline(&mut c.old).password(true));
                        ui.end_row();
                    }
                    ui.label("New passphrase");
                    ui.add(egui::TextEdit::singleline(&mut c.new).password(true).hint_text("empty = no passphrase"));
                    ui.end_row();
                    ui.label("Confirm");
                    ui.add(egui::TextEdit::singleline(&mut c.new2).password(true));
                    ui.end_row();
                });
                ui.checkbox(&mut c.remember, "Remember new passphrase in the password vault");
                if let Some(e) = &c.err {
                    ui.colored_label(theme::RED, e);
                }
                ui.horizontal(|ui| {
                    if ui.button("Save").clicked() {
                        done = Some(true);
                    }
                    if ui.button("Cancel").clicked() {
                        done = Some(false);
                    }
                });
            });
            match done {
                Some(true) if c.new != c.new2 => c.err = Some("New passphrases do not match".into()),
                Some(true) => match change_passphrase(&c.path, &c.old, &c.new) {
                    Ok(()) => {
                        let label = c.path.display().to_string();
                        if c.remember && !c.new.is_empty() {
                            let _ = vault.put(EntryKind::Passphrase, "SSH key", &label, "", &c.new);
                        }
                        actions.push(KeyAction::Toast("Passphrase changed".into(), false));
                        self.change = None;
                        self.keys = scan();
                    }
                    Err(e) => c.err = Some(e),
                },
                Some(false) => self.change = None,
                _ => {}
            }
        }

        if let Some(ins) = &mut self.install {
            let mut done = None;
            egui::Window::new("Install public key on server").collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
                ui.label(format!("Appends {}.pub to ~/.ssh/authorized_keys on the server (ssh-copy-id).", ins.path.display()));
                ui.horizontal(|ui| {
                    ui.label("Server");
                    ui.add(egui::TextEdit::singleline(&mut ins.target).hint_text("user@host:port").desired_width(240.0));
                    egui::ComboBox::from_id_salt("inst").selected_text("saved session…").show_ui(ui, |ui| {
                        for (name, user, host, port) in sessions {
                            if ui.selectable_label(false, name).clicked() {
                                ins.target = if user.is_empty() { format!("{host}:{port}") } else { format!("{user}@{host}:{port}") };
                            }
                        }
                    });
                });
                ui.label(RichText::new("You will be asked for the server password once (auto-filled if it is stored).").small().color(theme::TEXT_DIM));
                ui.horizontal(|ui| {
                    if ui.add_enabled(!ins.target.trim().is_empty(), egui::Button::new("🚀 Install")).clicked() {
                        done = Some(true);
                    }
                    if ui.button("Cancel").clicked() {
                        done = Some(false);
                    }
                });
            });
            if let Some(ok) = done {
                let ins = self.install.take().unwrap();
                if ok {
                    if let Some(s) = crate::session::quick_connect(&ins.target) {
                        let dest = if s.username.is_empty() { s.host.clone() } else { format!("{}@{}", s.username, s.host) };
                        actions.push(KeyAction::Terminal {
                            title: format!("Install key → {}", s.host),
                            program: "ssh-copy-id".into(),
                            args: vec!["-i".into(), format!("{}.pub", ins.path.display()), "-p".into(), s.port.to_string(), dest],
                            host: s.host,
                            port: s.port,
                            user: s.username,
                        });
                    }
                }
            }
        }

        if let Some(a) = &mut self.add {
            let mut done = None;
            egui::Window::new("Add key to agent").collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
                ui.label(format!("Passphrase for {}", a.path.display()));
                let r = ui.add(egui::TextEdit::singleline(&mut a.pass).password(true).desired_width(280.0));
                r.request_focus();
                ui.checkbox(&mut a.remember, "Remember passphrase in the password vault");
                if let Some(e) = &a.err {
                    ui.colored_label(theme::RED, e);
                }
                ui.horizontal(|ui| {
                    if ui.button("Add").clicked() || ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        done = Some(true);
                    }
                    if ui.button("Cancel").clicked() {
                        done = Some(false);
                    }
                });
            });
            match done {
                Some(true) => {
                    let (path, pass, remember) = (a.path.clone(), a.pass.clone(), a.remember);
                    match agent_add(&path, Some(&pass)) {
                        Ok(()) => {
                            if remember {
                                let _ = vault.put(EntryKind::Passphrase, "SSH key", &path.display().to_string(), "", &pass);
                            }
                            self.add = None;
                            self.refresh_agent();
                            actions.push(KeyAction::Toast("Key added to the agent".into(), false));
                        }
                        Err(e) => {
                            let a = self.add.as_mut().unwrap();
                            a.err = Some(if e.to_lowercase().contains("bad passphrase") || e.is_empty() { "Wrong passphrase".into() } else { e });
                            a.pass.clear();
                        }
                    }
                }
                Some(false) => self.add = None,
                None => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_encrypt_and_change_passphrase() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("test-keys-{}", std::process::id()));
        let path = dir.join("id_test");
        let k = generate(KeyType::Ed25519, "me@test", "first", &path).unwrap();
        assert_eq!(k.algo, "ssh-ed25519");
        assert_eq!(k.bits, Some(256));
        assert!(k.public.starts_with("ssh-ed25519 ") && k.public.ends_with(" me@test"));
        let on_disk = PrivateKey::read_openssh_file(&path).unwrap();
        assert!(on_disk.is_encrypted());
        assert!(change_passphrase(&path, "wrong", "x").is_err());
        change_passphrase(&path, "first", "").unwrap();
        assert!(!PrivateKey::read_openssh_file(&path).unwrap().is_encrypted());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(dir);
    }
}
