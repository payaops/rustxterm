//! Password management UI (MobaXterm "passwords settings", master password,
//! "save this password?" prompt) and the login-prompt auto-fill engine.

use crate::config::{PasswordPolicy, Settings};
use crate::theme;
use crate::vault::{strength, EntryKind, Vault};
use egui::{Align2, Color32, Key, RichText, Vec2};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

// ------------------------------------------------------------------ prompt detection

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Prompt {
    Password,
    /// Passphrase for the SSH key at this path.
    Passphrase(String),
    /// `Username:` / `login:` (FreeRDP, Telnet …)
    Username,
    /// `Domain:` (FreeRDP)
    Domain,
}

fn same_kind(a: &Prompt, b: &Prompt) -> bool {
    std::mem::discriminant(a) == std::mem::discriminant(b)
}

/// Recognise a login prompt on the cursor line.
pub fn detect_prompt(line: &str) -> Option<Prompt> {
    let l = line.trim_end();
    let lower = l.to_lowercase();
    if lower.starts_with("[sudo]") || lower.contains("verification code") || lower.contains("new password") {
        return None;
    }
    if let Some(rest) = lower.strip_prefix("enter passphrase for key '") {
        if lower.ends_with("':") {
            let len = rest.len() - 2;
            let start = l.len() - rest.len();
            return Some(Prompt::Passphrase(l[start..start + len].to_string()));
        }
    }
    if lower.ends_with("password:") || (lower.contains("password for") && lower.ends_with(':')) {
        return Some(Prompt::Password);
    }
    match lower.trim() {
        "domain:" => Some(Prompt::Domain),
        "username:" | "user name:" | "user:" | "login:" => Some(Prompt::Username),
        t if t.ends_with(" login:") && !t.starts_with("last login") => Some(Prompt::Username),
        _ => None,
    }
}

/// `user@host's password:` → `user`
pub fn prompt_user(line: &str) -> Option<String> {
    let l = line.trim();
    let (user, rest) = l.split_once('@')?;
    rest.contains("'s password").then(|| user.rsplit(' ').next().unwrap_or(user).to_string())
}

/// Output that means the login was rejected.
const FAIL_MARKERS: &[&str] = &[
    "denied",
    "incorrect",
    "logon_failure",
    "logon failure",
    "errconnect",
    "authentication failed",
    "auth fail",
    "login failed",
    "invalid credentials",
];

// ------------------------------------------------------------------ auto-fill engine

pub enum Lookup {
    Found(String),
    Locked,
    Missing,
}

pub struct SaveReq {
    pub kind: EntryKind,
    pub protocol: String,
    pub label: String,
    pub username: String,
    pub secret: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Username,
    Domain,
}

pub enum WatchEvent {
    /// Type this text (followed by Enter) into the terminal.
    Fill(String),
    /// A typed password/passphrase that worked.
    Save(SaveReq),
    /// A typed username/domain that worked — store it in the saved session.
    SaveField(Field, String),
    NeedUnlock,
}

/// What the watcher needs to know about the session.
pub struct SessionInfo {
    pub protocol: String,
    /// `host:port`
    pub server: String,
    pub username: String,
    pub domain: String,
    /// Session uses a named credential: never save typed passwords as session passwords.
    pub uses_credential: bool,
    /// How long the client must keep running without errors to count as logged in.
    pub success_delay: Duration,
}

impl SessionInfo {
    pub fn delay_for(protocol: &str) -> Duration {
        // FreeRDP needs a few seconds for NLA/TLS before it reports failures.
        if protocol.eq_ignore_ascii_case("RDP") { Duration::from_secs(6) } else { Duration::from_millis(2500) }
    }
}

struct Typing {
    prompt: Prompt,
    row: i64,
    user: String,
    buf: Vec<u8>,
}

struct Submitted {
    prompt: Prompt,
    row: i64,
    user: String,
    /// `None` when we auto-filled it.
    typed: Option<String>,
    at: Instant,
}

/// Per-terminal login watcher. Only active during the login phase so a stored
/// password is never typed into a prompt shown later (sudo, a malicious server …).
///
/// Rows are absolute buffer rows (scrollback + screen) so they stay valid while
/// output scrolls.
pub struct AuthWatch {
    started: Instant,
    done: bool,
    typing: Option<Typing>,
    submitted: Option<Submitted>,
    /// Prompt kinds whose auto-filled answer was rejected — never auto-fill them again.
    failed: Vec<Prompt>,
    handled_row: Option<i64>,
    /// Username typed at a `Username:` prompt (used to key the password).
    login_user: Option<String>,
    /// Saves held back until the whole login succeeds.
    pending: Vec<WatchEvent>,
}

impl Default for AuthWatch {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            done: false,
            typing: None,
            submitted: None,
            failed: vec![],
            handled_row: None,
            login_user: None,
            pending: vec![],
        }
    }
}

const LOGIN_WINDOW: Duration = Duration::from_secs(180);

impl AuthWatch {
    pub fn active(&self) -> bool {
        !self.done
    }

    /// Feed keyboard input sent to this terminal.
    pub fn on_input(&mut self, bytes: &[u8]) {
        let Some(t) = &mut self.typing else { return };
        let mut data = bytes.to_vec();
        for marker in [&b"\x1b[200~"[..], &b"\x1b[201~"[..]] {
            while let Some(p) = data.windows(marker.len()).position(|w| w == marker) {
                data.drain(p..p + marker.len());
            }
        }
        for b in data {
            match b {
                b'\r' | b'\n' => {
                    let t = self.typing.take().unwrap();
                    let typed = String::from_utf8_lossy(&t.buf).into_owned();
                    if t.prompt == Prompt::Username && !typed.trim().is_empty() {
                        self.login_user = Some(typed.trim().to_string());
                    }
                    self.submitted = Some(Submitted { prompt: t.prompt, row: t.row, user: t.user, typed: Some(typed), at: Instant::now() });
                    return;
                }
                0x7f | 0x08 => {
                    // drop a whole UTF-8 character
                    while let Some(c) = t.buf.pop() {
                        if c & 0xC0 != 0x80 {
                            break;
                        }
                    }
                }
                0x15 => t.buf.clear(),
                0x03 | 0x04 => {
                    self.typing = None;
                    self.done = true;
                    return;
                }
                b if b >= 0x20 => t.buf.push(b),
                _ => {}
            }
        }
    }

    fn user(&self, info: &SessionInfo, from_prompt: &str) -> String {
        self.login_user.clone().filter(|u| !u.is_empty()).unwrap_or_else(|| {
            if info.username.is_empty() { from_prompt.to_string() } else { info.username.clone() }
        })
    }

    fn save_event(&self, s: &Submitted, info: &SessionInfo) -> Option<WatchEvent> {
        let typed = s.typed.clone().filter(|x| !x.trim().is_empty())?;
        Some(match &s.prompt {
            Prompt::Password if info.uses_credential => return None,
            Prompt::Password => WatchEvent::Save(SaveReq {
                kind: EntryKind::Password,
                protocol: info.protocol.clone(),
                label: info.server.clone(),
                username: self.user(info, &s.user),
                secret: typed,
            }),
            Prompt::Passphrase(path) => WatchEvent::Save(SaveReq {
                kind: EntryKind::Passphrase,
                protocol: "SSH key".into(),
                label: path.clone(),
                username: String::new(),
                secret: typed,
            }),
            Prompt::Username if typed.trim() != info.username => WatchEvent::SaveField(Field::Username, typed.trim().into()),
            Prompt::Domain if typed.trim() != info.domain => WatchEvent::SaveField(Field::Domain, typed.trim().into()),
            Prompt::Username | Prompt::Domain => return None,
        })
    }

    /// Called every frame.
    /// * `row` — absolute buffer row of the cursor, `line` — text left of the cursor
    /// * `since(row)` — all text printed from that absolute row to the cursor
    pub fn tick(
        &mut self,
        row: i64,
        line: &str,
        info: &SessionInfo,
        since: impl Fn(i64) -> String,
        lookup: impl Fn(&Prompt, &str) -> Lookup,
    ) -> Vec<WatchEvent> {
        let mut ev = vec![];
        if self.done {
            return ev;
        }
        if self.started.elapsed() > LOGIN_WINDOW && self.typing.is_none() && self.submitted.is_none() {
            self.done = true;
            return ev;
        }
        let prompt = detect_prompt(line);

        if let Some(s) = &self.submitted {
            match &prompt {
                Some(p) if row != s.row => {
                    if same_kind(p, &s.prompt) {
                        // asked again → the previous answer was wrong
                        if s.typed.is_none() && !self.failed.iter().any(|f| same_kind(f, p)) {
                            self.failed.push(p.clone());
                        }
                        self.pending.clear();
                    } else if let Some(e) = self.save_event(s, info) {
                        // accepted for now (e.g. domain, then password) — saved once the login succeeds
                        self.pending.push(e);
                    }
                    self.submitted = None;
                }
                _ if s.at.elapsed() > info.success_delay => {
                    let out = since(s.row).to_lowercase();
                    let failed = FAIL_MARKERS.iter().any(|m| out.contains(m));
                    if failed {
                        self.pending.clear();
                    } else {
                        if let Some(e) = self.save_event(s, info) {
                            self.pending.push(e);
                        }
                        ev.append(&mut self.pending);
                        self.done = true;
                    }
                    self.submitted = None;
                    return ev;
                }
                _ => return ev,
            }
        }

        let Some(p) = prompt else {
            self.typing = None;
            return ev;
        };
        let user = prompt_user(line).unwrap_or_default();
        let may_fill = !self.failed.iter().any(|f| same_kind(f, &p));
        let untouched = self.typing.as_ref().is_none_or(|t| t.buf.is_empty());
        if may_fill && untouched && self.handled_row != Some(row) {
            let answer = match &p {
                Prompt::Username if !info.username.is_empty() => Lookup::Found(info.username.clone()),
                Prompt::Domain if !info.domain.is_empty() => Lookup::Found(info.domain.clone()),
                Prompt::Username | Prompt::Domain => Lookup::Missing,
                _ => lookup(&p, &self.user(info, &user)),
            };
            match answer {
                Lookup::Found(text) => {
                    ev.push(WatchEvent::Fill(text));
                    self.handled_row = Some(row);
                    self.typing = None;
                    self.submitted = Some(Submitted { prompt: p, row, user, typed: None, at: Instant::now() });
                    return ev;
                }
                Lookup::Locked => ev.push(WatchEvent::NeedUnlock),
                Lookup::Missing => {}
            }
        }
        if self.typing.as_ref().is_none_or(|t| t.row != row || t.prompt != p) {
            self.typing = Some(Typing { prompt: p, row, user, buf: vec![] });
        }
        ev
    }
}

// ------------------------------------------------------------------ UI

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Passwords,
    Credentials,
}

struct CredEdit {
    idx: Option<usize>,
    name: String,
    user: String,
    pass: String,
    show: bool,
}

struct MasterDlg {
    pw: String,
    pw2: String,
    show: bool,
    err: Option<String>,
}

enum AfterAuth {
    Reveal,
    Export,
    MasterSettings,
}

struct Unlock {
    pw: String,
    show: bool,
    err: bool,
    reason: String,
    /// Identity confirmation (always asks even when unlocked).
    confirm: Option<AfterAuth>,
}

pub struct Passwords {
    pub vault: Vault,
    pub open: bool,
    tab: Tab,
    selected: Option<usize>,
    revealed: bool,
    cred_edit: Option<CredEdit>,
    master: Option<MasterDlg>,
    unlock: Option<Unlock>,
    declined_at: Option<Instant>,
    saves: VecDeque<SaveReq>,
    save_dont_ask: bool,
    status: Option<(String, bool)>,
}

impl Passwords {
    pub fn new(settings: &Settings) -> Self {
        let mut p = Self {
            vault: Vault::load(),
            open: false,
            tab: Tab::Passwords,
            selected: None,
            revealed: false,
            cred_edit: None,
            master: None,
            unlock: None,
            declined_at: None,
            saves: VecDeque::new(),
            save_dont_ask: false,
            status: None,
        };
        if p.vault.has_master() && settings.master_prompt_startup {
            p.request_unlock("Unlock your password vault");
        }
        p
    }

    /// A dialog of ours currently wants the keyboard.
    pub fn modal_open(&self) -> bool {
        self.unlock.is_some() || self.master.is_some() || self.cred_edit.is_some() || !self.saves.is_empty()
    }

    /// Esc: close the topmost password dialog/window. Returns true if something closed.
    pub fn close_top(&mut self) -> bool {
        if self.unlock.take().is_some() {
            self.declined_at = Some(Instant::now());
        } else if self.master.take().is_some() || self.cred_edit.take().is_some() {
        } else if self.saves.pop_front().is_some() {
            // Esc on "Do you want to save this password?" = No
        } else if self.open {
            self.open = false;
            self.revealed = false;
        } else {
            return false;
        }
        true
    }

    pub fn request_unlock(&mut self, reason: &str) {
        if self.unlock.is_none() && self.vault.is_locked() && self.declined_at.is_none_or(|t| t.elapsed() > Duration::from_secs(30)) {
            self.unlock = Some(Unlock { pw: String::new(), show: false, err: false, reason: reason.into(), confirm: None });
        }
    }

    fn confirm_identity(&mut self, then: AfterAuth) {
        if self.vault.has_master() {
            self.unlock = Some(Unlock {
                pw: String::new(),
                show: false,
                err: false,
                reason: "Please enter your master password to confirm your identity".into(),
                confirm: Some(then),
            });
        } else {
            self.after_auth(then);
        }
    }

    fn after_auth(&mut self, a: AfterAuth) {
        match a {
            AfterAuth::Reveal => self.revealed = true,
            AfterAuth::Export => self.export(),
            AfterAuth::MasterSettings => self.master = Some(MasterDlg { pw: String::new(), pw2: String::new(), show: false, err: None }),
        }
    }

    /// Lookup used by the auto-fill engine.
    pub fn lookup(&self, prompt: &Prompt, protocol: &str, server: &str, username: &str, credential: &str) -> Lookup {
        let r = match prompt {
            Prompt::Password if !credential.is_empty() => self.vault.get(EntryKind::Credential, "", credential, ""),
            Prompt::Password => self.vault.get(EntryKind::Password, protocol, server, username),
            Prompt::Passphrase(path) => self.vault.get(EntryKind::Passphrase, "", path, ""),
            Prompt::Username | Prompt::Domain => Ok(None),
        };
        match r {
            Ok(Some(s)) => Lookup::Found(s),
            Ok(None) => Lookup::Missing,
            Err(()) => Lookup::Locked,
        }
    }

    /// Apply the save policy to a password the user typed successfully.
    pub fn offer_save(&mut self, req: SaveReq, settings: &Settings) {
        if req.kind == EntryKind::Passphrase && !settings.save_passphrases {
            return;
        }
        if let Ok(Some(existing)) = self.vault.get(req.kind, &req.protocol, &req.label, &req.username) {
            if existing == req.secret {
                return;
            }
        }
        match settings.password_policy {
            PasswordPolicy::Never => {}
            PasswordPolicy::Always if !self.vault.is_locked() => self.store(req),
            _ => self.saves.push_back(req),
        }
    }

    fn store(&mut self, r: SaveReq) {
        match self.vault.put(r.kind, &r.protocol, &r.label, &r.username, &r.secret) {
            Ok(()) => self.status = Some((format!("Saved {} for {}", if r.kind == EntryKind::Passphrase { "passphrase" } else { "password" }, r.label), false)),
            Err(e) => self.status = Some((e, true)),
        }
    }

    pub fn take_status(&mut self) -> Option<(String, bool)> {
        self.status.take()
    }

    fn export(&mut self) {
        let Some(path) = rfd::FileDialog::new().set_file_name("rustxterm-passwords.csv").save_file() else { return };
        let mut out = String::from("type,protocol,name_or_server,username,password\n");
        let q = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
        for (i, e) in self.vault.entries().iter().enumerate() {
            out += &format!(
                "{:?},{},{},{},{}\n",
                e.kind,
                q(&e.protocol),
                q(&e.label),
                q(&e.username),
                q(&self.vault.reveal(i).unwrap_or_default())
            );
        }
        let r = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&path)
                .and_then(|mut f| std::io::Write::write_all(&mut f, out.as_bytes()))
        };
        self.status = Some(match r {
            Ok(()) => (format!("Exported (UNENCRYPTED) to {}", path.display()), false),
            Err(e) => (e.to_string(), true),
        });
    }

    /// Draw all password-related windows. Returns true when settings changed.
    pub fn ui(&mut self, ctx: &egui::Context, settings: &mut Settings) -> bool {
        let mut changed = false;
        if self.open {
            changed |= self.manager(ctx, settings);
        }
        self.cred_dialog(ctx);
        changed |= self.master_dialog(ctx, settings);
        self.unlock_dialog(ctx);
        changed |= self.save_dialog(ctx, settings);
        changed
    }

    fn manager(&mut self, ctx: &egui::Context, settings: &mut Settings) -> bool {
        let mut changed = false;
        let mut open = true;
        egui::Window::new("🔒 RustXterm passwords settings").open(&mut open).default_width(640.0).collapsible(false).show(ctx, |ui| {
            egui::Frame::new().fill(theme::PANEL_LIGHT).corner_radius(4).inner_margin(8).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Save sessions passwords").strong());
                    for (p, l) in [(PasswordPolicy::Always, "Always"), (PasswordPolicy::Never, "Never"), (PasswordPolicy::Ask, "Ask")] {
                        changed |= ui.radio_value(&mut settings.password_policy, p, l).changed();
                    }
                });
                changed |= ui.checkbox(&mut settings.save_passphrases, "Save SSH keys passphrases as well").changed();
                ui.horizontal(|ui| {
                    let (txt, col) = match (self.vault.has_master(), self.vault.is_locked()) {
                        (false, _) => ("⚠ No master password — secrets are encrypted with a key stored on this computer", theme::ORANGE),
                        (true, true) => ("🔒 Protected by master password (locked)", theme::GREEN),
                        (true, false) => ("🔓 Protected by master password (unlocked)", theme::GREEN),
                    };
                    ui.label(RichText::new(txt).color(col).small());
                });
                ui.horizontal(|ui| {
                    if ui.button("🔑 Master Password settings").clicked() {
                        if self.vault.has_master() {
                            self.confirm_identity(AfterAuth::MasterSettings);
                        } else {
                            self.after_auth(AfterAuth::MasterSettings);
                        }
                    }
                    if self.vault.has_master() && !self.vault.is_locked() && ui.button("🔒 Lock now").clicked() {
                        self.vault.lock();
                        self.revealed = false;
                    }
                    if self.vault.is_locked() && ui.button("🔓 Unlock").clicked() {
                        self.declined_at = None;
                        self.request_unlock("Unlock your password vault");
                    }
                });
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Passwords, "Passwords");
                ui.selectable_value(&mut self.tab, Tab::Credentials, "Credentials");
            });
            ui.separator();
            let kinds: &[EntryKind] = match self.tab {
                Tab::Passwords => &[EntryKind::Password, EntryKind::Passphrase],
                Tab::Credentials => &[EntryKind::Credential],
            };
            let rows: Vec<usize> =
                self.vault.entries().iter().enumerate().filter(|(_, e)| kinds.contains(&e.kind)).map(|(i, _)| i).collect();
            let mut copy: Option<String> = None;
            let mut edit: Option<usize> = None;
            egui::ScrollArea::vertical().max_height(260.0).auto_shrink([false, true]).show(ui, |ui| {
                egui::Grid::new("pw").striped(true).num_columns(4).min_col_width(80.0).spacing([16.0, 6.0]).show(ui, |ui| {
                    let heads: [&str; 4] =
                        if self.tab == Tab::Passwords { ["Protocol", "Username", "Server / key", "Password"] } else { ["Name", "Username", "", "Password"] };
                    for h in heads {
                        ui.label(RichText::new(h).strong().color(theme::ACCENT));
                    }
                    ui.end_row();
                    for &i in &rows {
                        let e = &self.vault.entries()[i];
                        let sel = self.selected == Some(i);
                        let first = if self.tab == Tab::Passwords { e.protocol.as_str() } else { e.label.as_str() };
                        let r = ui.add(egui::Button::selectable(sel, first));
                        ui.label(&e.username);
                        ui.label(if self.tab == Tab::Passwords { e.label.as_str() } else { "" });
                        let secret = if self.revealed { self.vault.reveal(i).unwrap_or_else(|| "🔒".into()) } else { "••••••••".into() };
                        ui.monospace(secret);
                        ui.end_row();
                        if r.clicked() {
                            self.selected = Some(i);
                        }
                        if r.double_clicked() && e.kind == EntryKind::Credential {
                            edit = Some(i);
                        }
                        r.context_menu(|ui| {
                            if ui.button("Copy username").clicked() {
                                copy = Some(e.username.clone());
                                ui.close();
                            }
                            if ui.button("Copy servername").clicked() {
                                copy = Some(e.label.clone());
                                ui.close();
                            }
                            if ui.add_enabled(!self.vault.is_locked(), egui::Button::new("Copy password")).clicked() {
                                copy = self.vault.reveal(i);
                                ui.close();
                            }
                        });
                    }
                });
                if rows.is_empty() {
                    ui.label(RichText::new("Nothing stored yet.").color(theme::TEXT_DIM));
                }
            });
            if let Some(c) = copy {
                ctx.copy_text(c);
            }
            if let Some(i) = edit {
                self.edit_credential(i);
            }
            ui.separator();
            ui.horizontal(|ui| {
                if self.tab == Tab::Credentials {
                    if ui.button("➕ New").clicked() {
                        self.cred_edit = Some(CredEdit { idx: None, name: String::new(), user: String::new(), pass: String::new(), show: false });
                    }
                    if ui.add_enabled(self.selected.is_some(), egui::Button::new("✏ Edit")).clicked() {
                        self.edit_credential(self.selected.unwrap());
                    }
                }
                if ui.button(if self.revealed { "🙈 Hide passwords" } else { "👁 Show passwords" }).clicked() {
                    if self.revealed {
                        self.revealed = false;
                    } else {
                        self.confirm_identity(AfterAuth::Reveal);
                    }
                }
                if ui.add_enabled(self.selected.is_some_and(|i| rows.contains(&i)), egui::Button::new("🗑 Delete selected")).clicked() {
                    self.vault.remove(self.selected.take().unwrap());
                }
                if ui.button("🗑 Delete all").clicked() {
                    for k in kinds {
                        self.vault.clear(*k);
                    }
                    self.selected = None;
                }
                if ui.button("💾 Export to file").clicked() {
                    self.confirm_identity(AfterAuth::Export);
                }
            });
        });
        if !open {
            self.open = false;
            self.revealed = false;
        }
        changed
    }

    fn edit_credential(&mut self, i: usize) {
        if self.vault.is_locked() {
            self.declined_at = None;
            self.request_unlock("Unlock the vault to edit credentials");
            return;
        }
        let e = &self.vault.entries()[i];
        if e.kind != EntryKind::Credential {
            return;
        }
        self.cred_edit = Some(CredEdit { idx: Some(i), name: e.label.clone(), user: e.username.clone(), pass: self.vault.reveal(i).unwrap_or_default(), show: false });
    }

    /// Open the "new credential" dialog (used from the session editor).
    pub fn new_credential(&mut self) {
        self.cred_edit = Some(CredEdit { idx: None, name: String::new(), user: String::new(), pass: String::new(), show: false });
    }

    fn cred_dialog(&mut self, ctx: &egui::Context) {
        let Some(c) = &mut self.cred_edit else { return };
        let mut done = None;
        egui::Window::new("Credentials").collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
            egui::Grid::new("cred").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                ui.label("Name *");
                ui.text_edit_singleline(&mut c.name);
                ui.end_row();
                ui.label("Username");
                ui.text_edit_singleline(&mut c.user);
                ui.end_row();
                ui.label("Password");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut c.pass).password(!c.show));
                    ui.checkbox(&mut c.show, "Show");
                });
                ui.end_row();
            });
            ui.horizontal(|ui| {
                if ui.add_enabled(!c.name.trim().is_empty(), egui::Button::new("OK")).clicked() {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    done = Some(false);
                }
            });
        });
        if let Some(ok) = done {
            let c = self.cred_edit.take().unwrap();
            if ok {
                let r = match c.idx {
                    Some(i) => self.vault.update(i, c.name.trim(), c.user.trim(), Some(&c.pass)),
                    None => self.vault.put(EntryKind::Credential, "", c.name.trim(), c.user.trim(), &c.pass),
                };
                if let Err(e) = r {
                    self.status = Some((e, true));
                }
            }
        }
    }

    fn master_dialog(&mut self, ctx: &egui::Context, settings: &mut Settings) -> bool {
        let Some(m) = &mut self.master else { return false };
        let mut changed = false;
        let mut done: Option<Option<bool>> = None; // Some(Some(true)) set, Some(Some(false)) remove, Some(None) cancel
        let has_master = self.vault.has_master();
        egui::Window::new("RustXterm Master Password").collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
            ui.set_max_width(460.0);
            ui.label("Enter a \"Master Password\" to protect your password vault.\nThe master password is used to encrypt all your stored passwords.");
            ui.label(RichText::new("IMPORTANT: DO NOT FORGET YOUR MASTER PASSWORD — stored passwords cannot be recovered without it.").color(theme::ORANGE));
            ui.add_space(6.0);
            egui::Grid::new("mp").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                ui.label("My master password:");
                ui.add(egui::TextEdit::singleline(&mut m.pw).password(!m.show));
                ui.end_row();
                ui.label("Re-type my master password:");
                ui.add(egui::TextEdit::singleline(&mut m.pw2).password(!m.show));
                ui.end_row();
                ui.label("Master password strength:");
                let s = strength(&m.pw);
                let (t, c) = match s {
                    0 => ("very weak", theme::RED),
                    1 => ("weak", theme::RED),
                    2 => ("medium", theme::ORANGE),
                    3 => ("strong", theme::GREEN),
                    _ => ("very strong", theme::GREEN),
                };
                ui.add(egui::ProgressBar::new((s as f32 + 1.0) / 5.0).fill(c).text(t).desired_width(200.0));
                ui.end_row();
            });
            ui.checkbox(&mut m.show, "Show password");
            ui.add_space(4.0);
            ui.label(RichText::new("Prompt me for my master password").strong());
            changed |= ui.radio_value(&mut settings.master_prompt_startup, false, "only when a stored password is needed").changed();
            changed |= ui.radio_value(&mut settings.master_prompt_startup, true, "at every RustXterm startup").changed();
            if let Some(e) = &m.err {
                ui.colored_label(theme::RED, e);
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button(if has_master { "Change master password" } else { "Secure my stored passwords" }).clicked() {
                    done = Some(Some(true));
                }
                if has_master && ui.button("Remove master password").clicked() {
                    done = Some(Some(false));
                }
                if ui.button("Cancel").clicked() {
                    done = Some(None);
                }
            });
        });
        match done {
            Some(Some(true)) => {
                let m = self.master.as_mut().unwrap();
                if m.pw.chars().count() < 6 {
                    m.err = Some("Use at least 6 characters.".into());
                } else if m.pw != m.pw2 {
                    m.err = Some("The two passwords do not match.".into());
                } else {
                    let pw = m.pw.clone();
                    match self.vault.set_master(Some(&pw)) {
                        Ok(()) => {
                            self.master = None;
                            self.status = Some(("Master password set — stored passwords re-encrypted".into(), false));
                        }
                        Err(e) => self.master.as_mut().unwrap().err = Some(e),
                    }
                }
            }
            Some(Some(false)) => match self.vault.set_master(None) {
                Ok(()) => {
                    self.master = None;
                    self.status = Some(("Master password removed".into(), false));
                }
                Err(e) => self.master.as_mut().unwrap().err = Some(e),
            },
            Some(None) => self.master = None,
            None => {}
        }
        changed
    }

    fn unlock_dialog(&mut self, ctx: &egui::Context) {
        let Some(u) = &mut self.unlock else { return };
        let mut done = None;
        egui::Window::new("RustXterm — master password").collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
            ui.label(RichText::new("🔒").size(28.0).color(theme::ACCENT));
            ui.label(&u.reason);
            let r = ui.add(egui::TextEdit::singleline(&mut u.pw).password(!u.show).hint_text("Master password").desired_width(280.0));
            r.request_focus();
            ui.checkbox(&mut u.show, "Show password");
            if u.err {
                ui.colored_label(theme::RED, "Wrong master password");
            }
            ui.horizontal(|ui| {
                if ui.button("OK").clicked() || ui.input(|i| i.key_pressed(Key::Enter)) {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() || ui.input(|i| i.key_pressed(Key::Escape)) {
                    done = Some(false);
                }
            });
        });
        match done {
            Some(true) => {
                let pw = self.unlock.as_ref().unwrap().pw.clone();
                let ok = if self.vault.is_locked() {
                    self.vault.unlock(&pw)
                } else {
                    // identity confirmation on an unlocked vault: verify on a fresh copy
                    let mut probe = Vault::load();
                    probe.unlock(&pw)
                };
                if ok {
                    let u = self.unlock.take().unwrap();
                    self.declined_at = None;
                    if let Some(a) = u.confirm {
                        self.after_auth(a);
                    }
                } else {
                    let u = self.unlock.as_mut().unwrap();
                    u.err = true;
                    u.pw.clear();
                }
            }
            Some(false) => {
                self.unlock = None;
                self.declined_at = Some(Instant::now());
            }
            None => {}
        }
    }

    fn save_dialog(&mut self, ctx: &egui::Context, settings: &mut Settings) -> bool {
        let Some(r) = self.saves.front() else { return false };
        let mut answer = None;
        let what = if r.kind == EntryKind::Passphrase { format!("the passphrase of\n{}", r.label) } else { format!("the {} password of {}@{}", r.protocol, r.username, r.label) };
        egui::Window::new("RustXterm").collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("🔑").size(30.0).color(theme::ACCENT));
                ui.vertical(|ui| {
                    ui.label(RichText::new("Do you want to save this password?").strong().size(15.0));
                    ui.label(RichText::new(what).color(theme::TEXT_DIM));
                });
            });
            ui.label(
                RichText::new(if self.vault.has_master() {
                    "Your password will be encrypted with a key derived from your Master Password (Argon2id + AES-256-GCM)."
                } else {
                    "Tip: set a Master Password in the passwords settings to protect stored passwords."
                })
                .small()
                .color(Color32::GRAY),
            );
            ui.checkbox(&mut self.save_dont_ask, "Do not show this message again");
            ui.horizontal(|ui| {
                if ui.button("   Yes   ").clicked() {
                    answer = Some(true);
                }
                if ui.button("   No   ").clicked() {
                    answer = Some(false);
                }
            });
        });
        let Some(yes) = answer else { return false };
        let mut changed = false;
        if self.save_dont_ask {
            settings.password_policy = if yes { PasswordPolicy::Always } else { PasswordPolicy::Never };
            self.save_dont_ask = false;
            changed = true;
        }
        if yes {
            if self.vault.is_locked() {
                self.declined_at = None;
                self.request_unlock("Unlock your vault to save this password");
                return changed; // keep request queued until unlocked
            }
            let r = self.saves.pop_front().unwrap();
            self.store(r);
        } else {
            self.saves.pop_front();
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: Duration = Duration::from_millis(30);

    fn info() -> SessionInfo {
        SessionInfo {
            protocol: "SSH".into(),
            server: "web:22".into(),
            username: String::new(),
            domain: String::new(),
            uses_credential: false,
            success_delay: FAST,
        }
    }

    fn rdp() -> SessionInfo {
        SessionInfo { protocol: "RDP".into(), server: "win:3389".into(), username: "PaYa".into(), ..info() }
    }

    fn wait() {
        std::thread::sleep(FAST + Duration::from_millis(20));
    }

    #[test]
    fn detects_prompts() {
        assert_eq!(detect_prompt("root@web's password: "), Some(Prompt::Password));
        assert_eq!(detect_prompt("Password:"), Some(Prompt::Password));
        assert_eq!(detect_prompt("[sudo] password for paya:"), None);
        assert_eq!(
            detect_prompt("Enter passphrase for key '/home/u/.ssh/id_ed25519': "),
            Some(Prompt::Passphrase("/home/u/.ssh/id_ed25519".into()))
        );
        assert_eq!(detect_prompt("Domain:"), Some(Prompt::Domain));
        assert_eq!(detect_prompt("Username: "), Some(Prompt::Username));
        assert_eq!(detect_prompt("router1 login: "), Some(Prompt::Username));
        assert_eq!(detect_prompt("Last login: Tue Oct 20 from 10.0.0.1"), None);
        assert_eq!(prompt_user("root@web's password:").as_deref(), Some("root"));
        assert_eq!(detect_prompt("$ ls"), None);
    }

    #[test]
    fn fills_stored_password_once_and_stops_after_failure() {
        let mut w = AuthWatch::default();
        let ev = w.tick(0, "root@web's password: ", &info(), |_| String::new(), |_, u| {
            assert_eq!(u, "root");
            Lookup::Found("pw".into())
        });
        assert!(matches!(ev.as_slice(), [WatchEvent::Fill(s)] if s == "pw"));
        // server asks again on the next row → stored password was wrong, no second auto-fill
        let ev = w.tick(1, "root@web's password: ", &info(), |_| String::new(), |_, _| Lookup::Found("pw".into()));
        assert!(ev.is_empty());
        // user types the right one
        w.on_input(b"good\r");
        wait();
        let ev = w.tick(2, "root@web:~# ", &info(), |_| "root@web:~# ".into(), |_, _| Lookup::Missing);
        assert!(matches!(ev.as_slice(), [WatchEvent::Save(r)] if r.secret == "good" && r.username == "root"));
        assert!(!w.active(), "login phase is over");
    }

    #[test]
    fn typed_password_with_backspace_is_captured() {
        let mut w = AuthWatch::default();
        w.tick(0, "Password:", &info(), |_| String::new(), |_, _| Lookup::Missing);
        w.on_input(b"abx\x7fc\r");
        wait();
        let ev = w.tick(1, "$ ", &info(), |_| String::new(), |_, _| Lookup::Missing);
        assert!(matches!(ev.as_slice(), [WatchEvent::Save(r)] if r.secret == "abc"));
    }

    #[test]
    fn wrong_typed_password_is_not_saved() {
        let mut w = AuthWatch::default();
        w.tick(0, "Password:", &info(), |_| String::new(), |_, _| Lookup::Missing);
        w.on_input(b"bad\r");
        let ev = w.tick(1, "Password:", &info(), |_| String::new(), |_, _| Lookup::Missing);
        assert!(ev.is_empty());
    }

    #[test]
    fn rdp_saves_typed_domain_and_password_despite_noisy_logs() {
        let mut w = AuthWatch::default();
        let i = rdp();
        w.tick(10, "Domain:", &i, |_| String::new(), |_, _| Lookup::Missing);
        w.on_input(b"CORP\r");
        w.tick(11, "Password:", &i, |_| String::new(), |_, _| Lookup::Missing);
        w.on_input(b"s3cret\r");
        wait();
        // FreeRDP keeps logging harmless warnings that contain "failed"
        let logs = "[WARN][com.freerdp.client.x11.cliprdr] - failed to get clipboard data\n";
        let ev = w.tick(14, "", &i, |_| logs.into(), |_, _| Lookup::Missing);
        assert_eq!(ev.len(), 2, "domain + password saved");
        assert!(matches!(&ev[0], WatchEvent::SaveField(Field::Domain, d) if d == "CORP"));
        assert!(matches!(&ev[1], WatchEvent::Save(r) if r.protocol == "RDP" && r.username == "PaYa" && r.secret == "s3cret" && r.label == "win:3389"));
    }

    #[test]
    fn rdp_logon_failure_saves_nothing() {
        let mut w = AuthWatch::default();
        let i = rdp();
        w.tick(10, "Domain:", &i, |_| String::new(), |_, _| Lookup::Missing);
        w.on_input(b"CORP\r");
        w.tick(11, "Password:", &i, |_| String::new(), |_, _| Lookup::Missing);
        w.on_input(b"wrong\r");
        wait();
        let logs = "[ERROR][com.freerdp.core] - [nla_recv_pdu]: ERRCONNECT_LOGON_FAILURE [0x00020014]\n";
        let ev = w.tick(15, "", &i, |_| logs.into(), |_, _| Lookup::Missing);
        assert!(ev.is_empty());
    }

    #[test]
    fn known_domain_and_username_are_auto_filled() {
        let mut w = AuthWatch::default();
        let i = SessionInfo { domain: "CORP".into(), ..rdp() };
        let ev = w.tick(3, "Domain: ", &i, |_| String::new(), |_, _| Lookup::Missing);
        assert!(matches!(ev.as_slice(), [WatchEvent::Fill(d)] if d == "CORP"));
        let ev = w.tick(4, "Username: ", &i, |_| String::new(), |_, _| Lookup::Missing);
        assert!(matches!(ev.as_slice(), [WatchEvent::Fill(u)] if u == "PaYa"));
        let ev = w.tick(5, "Password: ", &i, |_| String::new(), |p, u| {
            assert_eq!((p, u), (&Prompt::Password, "PaYa"));
            Lookup::Found("pw".into())
        });
        assert!(matches!(ev.as_slice(), [WatchEvent::Fill(p)] if p == "pw"));
    }

    #[test]
    fn typed_username_keys_the_saved_password() {
        let mut w = AuthWatch::default();
        let i = SessionInfo { username: String::new(), ..rdp() };
        w.tick(0, "Username:", &i, |_| String::new(), |_, _| Lookup::Missing);
        w.on_input(b"bob\r");
        w.tick(1, "Password:", &i, |_| String::new(), |_, u| {
            assert_eq!(u, "bob");
            Lookup::Missing
        });
        w.on_input(b"pw\r");
        wait();
        let ev = w.tick(3, "", &i, |_| String::new(), |_, _| Lookup::Missing);
        assert!(matches!(&ev[0], WatchEvent::SaveField(Field::Username, u) if u == "bob"));
        assert!(matches!(&ev[1], WatchEvent::Save(r) if r.username == "bob"));
    }
}
