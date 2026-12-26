//! Main window: menu, ribbon, sidebar, tabs, dialogs.

use crate::keys::{KeyAction, KeyManager};
use crate::passwords::{AuthWatch, Passwords, SessionInfo, WatchEvent};
use crate::config::{Config, CursorStyle, Macro, Session, SessionType, Tunnel, TunnelKind};
use crate::session::{self, Launch};
use crate::sftp::{monitor_bar, Monitor, SftpBrowser};
use crate::terminal::{TermOutput, Terminal};
use crate::theme::{self, Scheme};
use crate::tools::{Editor, HttpServer, PortScanner, PortsView};
use egui::{Align, Color32, CornerRadius, FontId, Key, Layout, Margin, RichText, Sense, Stroke, Vec2};
use std::collections::{BTreeSet, HashMap};
use std::time::Instant;

pub const APP_NAME: &str = "RustXterm";

/// A session row being dragged in the sidebar.
struct SessionDrag {
    ids: Vec<u64>,
    name: String,
}

struct TermTab {
    term: Terminal,
    session: Session,
    sftp: Option<SftpBrowser>,
    monitor: Option<Monitor>,
    /// Login-prompt watcher (password auto-fill / "save password?").
    auth: AuthWatch,
    /// The session as saved, when the toolbar proxy replaced its proxy settings.
    before_global_proxy: Option<Session>,
}

impl TermTab {
    /// The session to reconnect with: the toolbar proxy is decided again each time.
    fn reconnect_session(&self) -> Session {
        self.before_global_proxy.clone().unwrap_or_else(|| self.session.clone())
    }
}

enum TabKind {
    Home,
    Term(Box<TermTab>),
    Editor(Editor),
}

struct Tab {
    id: u64,
    name: Option<String>,
    kind: TabKind,
}

impl Tab {
    fn title(&self) -> String {
        if let Some(n) = &self.name {
            return n.clone();
        }
        match &self.kind {
            TabKind::Home => "Home".into(),
            TabKind::Term(t) => t.session.display_name(),
            TabKind::Editor(e) => e.title(),
        }
    }
    fn icon(&self) -> &'static str {
        match &self.kind {
            TabKind::Home => "🏠",
            TabKind::Term(t) => t.session.kind.icon(),
            TabKind::Editor(_) => "📝",
        }
    }
    fn term(&self) -> Option<&TermTab> {
        match &self.kind {
            TabKind::Term(t) => Some(t),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sidebar {
    Sessions,
    Tools,
    Macros,
    Sftp,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Split {
    Single,
    Vertical,
    Horizontal,
    Grid,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditPage {
    Advanced,
    Terminal,
    Bookmark,
}

struct MobaconfPrompt {
    path: std::path::PathBuf,
    /// None = the whole file is encrypted and can't be read without the master password.
    ini: Option<crate::mobaconf::Ini>,
    stored: usize,
    master: String,
    err: Option<String>,
}

struct SessionEditor {
    session: Session,
    /// Typed proxy password; goes to the vault on save, never into the session.
    proxy_password: String,
    is_new: bool,
    page: EditPage,
}

#[derive(Default)]
struct Tunnels {
    open: bool,
    edit: Option<(Option<usize>, Tunnel)>,
    running: HashMap<usize, u64>,
}

pub struct App {
    cfg: Config,
    tabs: Vec<Tab>,
    active: usize,
    next_tab: u64,
    sidebar: Sidebar,
    filter: String,
    editor: Option<SessionEditor>,
    settings_open: bool,
    about_open: bool,
    proxy_open: bool,
    /// Password typed in the proxy window (stored in the vault on save).
    proxy_password: String,
    macro_edit: Option<(Option<usize>, Macro)>,
    recording: Option<String>,
    tunnels: Tunnels,
    split: Split,
    multiexec: bool,
    scanner: PortScanner,
    ports: PortsView,
    http: HttpServer,
    find: Option<String>,
    find_hits: Option<usize>,
    toast: Option<(String, Instant, bool)>,
    dnd: crate::dnd::Dnd,
    session_sel: BTreeSet<u64>,
    session_anchor: Option<u64>,
    confirm_session_delete: Option<Vec<u64>>,
    rename: Option<(usize, String)>,
    fullscreen: bool,
    focus_active: bool,
    /// Opened by the MCP server beside the main window: saving on its own would
    /// overwrite whatever the main window changed since this one loaded the config.
    extra_window: bool,
    passwords: Passwords,
    keys: KeyManager,
    /// MobaRust import waiting for a passphrase: (typed passphrase, error)
    mobarust_prompt: Option<(String, Option<String>)>,
    /// MobaXterm .mobaconf import waiting for the master password.
    mobaconf_prompt: Option<MobaconfPrompt>,
    /// Font family currently installed from the Alacritty config.
    alac_font: Option<String>,
    alac_checked: Instant,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::apply(&cc.egui_ctx);
        let alac_font = crate::alacritty::current().and_then(|a| a.font_family.clone());
        crate::install_fonts(&cc.egui_ctx, alac_font.as_deref().and_then(crate::alacritty::font_file).as_deref());
        crate::dnd::clean_drag_out_dir();
        let cfg = Config::load();
        cc.egui_ctx.set_zoom_factor(cfg.settings.ui_zoom.clamp(0.5, 3.0));
        let mut app = Self {
            tabs: vec![Tab { id: 0, name: None, kind: TabKind::Home }],
            active: 0,
            next_tab: 1,
            sidebar: Sidebar::Sessions,
            filter: String::new(),
            editor: None,
            settings_open: false,
            about_open: false,
            proxy_open: false,
            proxy_password: String::new(),
            macro_edit: None,
            recording: None,
            tunnels: Tunnels::default(),
            split: Split::Single,
            multiexec: false,
            scanner: PortScanner::default(),
            ports: PortsView::default(),
            http: HttpServer::default(),
            find: None,
            find_hits: None,
            toast: None,
            dnd: crate::dnd::Dnd::new(cc),
            session_sel: BTreeSet::new(),
            session_anchor: None,
            confirm_session_delete: None,
            rename: None,
            fullscreen: false,
            extra_window: false,
            focus_active: false,
            passwords: Passwords::new(&cfg.settings),
            keys: KeyManager::default(),
            mobarust_prompt: None,
            mobaconf_prompt: None,
            alac_font: if cfg.settings.use_alacritty { alac_font } else { None },
            alac_checked: Instant::now(),
            cfg,
        };
        if app.cfg.settings.start_local_terminal {
            app.open_local(&cc.egui_ctx);
        }
        // `rustxterm --bookmark "<session name>"` (MobaXterm: -bookmark) opens a saved session.
        let args: Vec<String> = std::env::args().collect();
        for w in args.windows(2) {
            if w[0] == "--bookmark" || w[0] == "-bookmark" {
                match app.cfg.sessions.iter().find(|s| s.display_name().eq_ignore_ascii_case(&w[1])).cloned() {
                    Some(s) => app.open_session(&cc.egui_ctx, s),
                    None => app.notify(format!("No saved session named '{}'", w[1]), true),
                }
            }
            if w[0] == "--session-id" {
                app.extra_window = true;
                match app.cfg.sessions.iter().find(|s| s.id.to_string() == w[1]).cloned() {
                    Some(s) => app.open_session(&cc.egui_ctx, s),
                    None => app.notify(format!("No saved session with id {}", w[1]), true),
                }
            }
        }
        // Flags used by the desktop entry actions.
        for a in &args[1..] {
            match a.as_str() {
                "--local" if !app.cfg.settings.start_local_terminal => app.open_local(&cc.egui_ctx),
                "--new-session" => app.new_session_dialog(),
                "--keys" => app.keys.show(),
                "--passwords" => app.passwords.open = true,
                _ => {}
            }
        }
        let auto: Vec<usize> = app.cfg.tunnels.iter().enumerate().filter(|(_, t)| t.autostart).map(|(i, _)| i).collect();
        for i in auto {
            app.start_tunnel(&cc.egui_ctx, i);
        }
        app
    }

    /// Settings with the user's Alacritty config applied (cursor, blink, font size,
    /// padding, key bindings).
    fn effective_settings(&self, zoom: f32) -> crate::config::Settings {
        let mut st = self.cfg.settings.clone();
        let Some(a) = crate::alacritty::active() else { return st };
        if let Some(sh) = a.cursor_shape {
            st.cursor = match sh {
                crate::alacritty::Shape::Block => CursorStyle::Block,
                crate::alacritty::Shape::Underline => CursorStyle::Underline,
                crate::alacritty::Shape::Beam => CursorStyle::Beam,
            };
        }
        if let Some(b) = a.cursor_blink {
            st.cursor_blink = b;
        }
        st.runtime.blink_ms = a.blink_interval_ms.unwrap_or(750);
        st.runtime.blink_timeout_s = a.blink_timeout_s.unwrap_or(5);
        if let Some(p) = a.padding {
            st.runtime.pad = p;
        }
        st.runtime.bindings = a.bindings.clone();
        if let Some(c) = a.save_to_clipboard {
            st.copy_on_select = c;
        }
        // Alacritty sizes are points (1/72"); egui is 1/96" scaled by our zoom.
        if let Some(pt) = a.font_size {
            st.font_size = pt * 96.0 / 72.0 / zoom.max(0.1);
        }
        st
    }

    /// Palette for a terminal: a per-session scheme wins, otherwise the global scheme
    /// overlaid with the Alacritty colors.
    fn palette_for(&self, session: &Session) -> theme::Palette {
        match session.scheme {
            Some(sc) => sc.palette(),
            None => {
                let p = self.cfg.settings.scheme.palette();
                match crate::alacritty::active() {
                    Some(a) => {
                        let mut p = p.with_alacritty(&a);
                        if !self.cfg.settings.transparent_terminal {
                            p.opacity = 1.0; // solid background unless transparency was asked for
                        }
                        p
                    }
                    None => p,
                }
            }
        }
    }

    /// Follow the Alacritty config: toggle, live reload, font family.
    fn sync_alacritty(&mut self, ctx: &egui::Context) {
        crate::alacritty::ENABLED.store(self.cfg.settings.use_alacritty, std::sync::atomic::Ordering::Relaxed);
        if self.alac_checked.elapsed() > std::time::Duration::from_secs(1) {
            self.alac_checked = Instant::now();
            if crate::alacritty::poll_reload() && self.cfg.settings.use_alacritty {
                match crate::alacritty::error() {
                    Some(e) => self.notify(format!("Alacritty config error: {e}"), true),
                    None => self.notify("Reloaded Alacritty config", false),
                }
            }
            ctx.request_repaint_after(std::time::Duration::from_secs(1));
        }
        let want = crate::alacritty::active().and_then(|a| a.font_family.clone());
        if want != self.alac_font {
            crate::install_fonts(ctx, want.as_deref().and_then(crate::alacritty::font_file).as_deref());
            self.alac_font = want;
        }
    }

    fn notify(&mut self, msg: impl Into<String>, error: bool) {
        self.toast = Some((msg.into(), Instant::now(), error));
    }

    fn local_session(&self) -> Session {
        Session { kind: SessionType::Shell, ..Default::default() }
    }

    fn open_local(&mut self, ctx: &egui::Context) {
        let s = self.local_session();
        self.open_session(ctx, s);
    }

    fn spawn_term(&mut self, ctx: &egui::Context, s: &Session, tab_id: u64) -> Result<Option<TermTab>, String> {
        // A named credential supplies the username when the session has none.
        let mut resolved = s.clone();
        if !resolved.credential.is_empty() && resolved.username.trim().is_empty() {
            if let Some(u) = self.passwords.vault.credential_user(&resolved.credential) {
                resolved.username = u;
            }
        }
        session::apply_default_user(&mut resolved);
        let saved = resolved.clone();
        let before_global_proxy = session::apply_global_proxy(&mut resolved, &self.cfg.settings.proxy).then_some(saved);
        if before_global_proxy.is_some() {
            self.notify(format!("{} is in Iran: connecting through the proxy", resolved.display_name()), false);
        }
        crate::xray::localize(&mut resolved, &self.passwords.vault)?;
        let env = session::proxy_env(&resolved, &self.passwords.vault);
        let s = &resolved;
        match session::build(s, &self.cfg.settings.default_shell, tab_id) {
            Launch::External { program, args } => {
                if session::which(&program).is_none() {
                    return Err(missing_client(&program, s.kind));
                }
                std::process::Command::new(&program).args(&args).spawn().map_err(|e| format!("{program}: {e}"))?;
                Ok(None)
            }
            Launch::Terminal { program, args, ssh } => {
                // Plain local terminals use Alacritty's `terminal.shell` when configured.
                let (program, args) = match crate::alacritty::active().and_then(|a| a.shell.clone()) {
                    Some((p, a)) if s.kind == SessionType::Shell && s.shell.trim().is_empty() && s.command.trim().is_empty() => {
                        (session::default_shell(&p), if a.is_empty() { args } else { a })
                    }
                    _ => (program, args),
                };
                if session::which(&program).is_none() {
                    return Err(missing_client(&program, s.kind));
                }
                let cwd = (!s.startup_dir.trim().is_empty()).then(|| shellexpand(&s.startup_dir).into());
                let term = Terminal::spawn(ctx, tab_id, &program, &args, cwd, ssh.clone(), self.cfg.settings.scrollback, env)
                    .map_err(|e| format!("Failed to start {program}: {e}"))?;
                let sftp = ssh.clone().filter(|_| s.sftp_browser).map(SftpBrowser::new);
                let monitor = ssh.filter(|_| s.remote_monitoring).map(Monitor::new);
                Ok(Some(TermTab { term, session: s.clone(), sftp, monitor, auth: AuthWatch::default(), before_global_proxy }))
            }
        }
    }

    fn open_session(&mut self, ctx: &egui::Context, s: Session) {
        if s.id != 0 && !self.extra_window {
            self.cfg.push_recent(s.id);
            self.cfg.save();
        }
        let id = self.next_tab;
        self.next_tab += 1;
        match self.spawn_term(ctx, &s, id) {
            Ok(Some(tt)) => {
                if tt.sftp.is_some() {
                    self.sidebar = Sidebar::Sftp;
                }
                self.tabs.push(Tab { id, name: None, kind: TabKind::Term(Box::new(tt)) });
                self.active = self.tabs.len() - 1;
                self.focus_active = true;
            }
            Ok(None) => self.notify(format!("Launched {} session {}", s.kind.label(), s.display_name()), false),
            Err(e) => self.notify(e, true),
        }
    }

    fn restart_tab(&mut self, ctx: &egui::Context, idx: usize) {
        let Some(TabKind::Term(t)) = self.tabs.get(idx).map(|t| &t.kind) else { return };
        let s = t.reconnect_session();
        let id = self.next_tab;
        self.next_tab += 1;
        match self.spawn_term(ctx, &s, id) {
            Ok(Some(tt)) => {
                self.tabs[idx].kind = TabKind::Term(Box::new(tt));
                self.tabs[idx].id = id;
                self.focus_active = true;
            }
            Ok(None) => {}
            Err(e) => self.notify(e, true),
        }
    }

    fn close_tab(&mut self, idx: usize) {
        if idx >= self.tabs.len() {
            return;
        }
        let id = self.tabs[idx].id;
        self.tunnels.running.retain(|_, t| *t != id);
        self.tabs.remove(idx);
        if self.tabs.is_empty() {
            self.tabs.push(Tab { id: 0, name: None, kind: TabKind::Home });
        }
        if self.active >= self.tabs.len() {
            self.active = self.tabs.len() - 1;
        } else if self.active > idx {
            self.active -= 1;
        }
    }

    fn send_to_targets(&mut self, bytes: &[u8], origin: Option<usize>) {
        if self.multiexec {
            for t in &self.tabs {
                if let Some(tt) = t.term() {
                    tt.term.write(bytes);
                }
            }
        } else if let Some(tt) = self.tabs.get(origin.unwrap_or(self.active)).and_then(|t| t.term()) {
            tt.term.write(bytes);
        }
    }

    fn play_macro(&mut self, i: usize) {
        if let Some(m) = self.cfg.macros.get(i) {
            let text = m.text.replace("\r\n", "\r").replace('\n', "\r");
            self.send_to_targets(text.as_bytes(), None);
            self.focus_active = true;
        }
    }

    /// Watch login prompts of every terminal: auto-fill stored secrets, offer to save typed ones.
    fn auth_tick(&mut self) {
        let mut saves = vec![];
        let mut fields: Vec<(u64, crate::passwords::Field, String)> = vec![];
        let mut need_unlock = false;
        let passwords = &self.passwords;
        for tab in self.tabs.iter_mut() {
            let TabKind::Term(t) = &mut tab.kind else { continue };
            if !t.auth.active() || t.term.exited || !t.session.kind.needs_host() {
                continue;
            }
            let (row, line) = t.term.cursor_line();
            let s = &t.session;
            let info = SessionInfo {
                protocol: s.kind.label().to_string(),
                server: format!("{}:{}", s.host.trim(), s.port),
                username: if s.username.trim().is_empty() {
                    passwords.vault.credential_user(&s.credential).unwrap_or_default()
                } else {
                    s.username.trim().to_string()
                },
                domain: s.domain.trim().to_string(),
                uses_credential: !s.credential.is_empty(),
                success_delay: SessionInfo::delay_for(s.kind.label()),
            };
            let term = &t.term;
            let events = t.auth.tick(
                row,
                &line,
                &info,
                |from| term.text_since(from),
                |p, user| passwords.lookup(p, &info.protocol, &info.server, user, &s.credential),
            );
            for ev in events {
                match ev {
                    WatchEvent::Fill(secret) => t.term.write(format!("{secret}\r").as_bytes()),
                    WatchEvent::Save(req) => saves.push(req),
                    WatchEvent::SaveField(f, v) => {
                        use crate::passwords::Field;
                        match f {
                            Field::Username => t.session.username = v.clone(),
                            Field::Domain => t.session.domain = v.clone(),
                        }
                        fields.push((t.session.id, f, v));
                    }
                    WatchEvent::NeedUnlock => need_unlock = true,
                }
            }
        }
        if need_unlock {
            self.passwords.request_unlock("A stored password is needed to log in.\nEnter your master password to unlock the vault.");
        }
        for r in saves {
            self.passwords.offer_save(r, &self.cfg.settings);
        }
        // Remember a username/domain typed at the login prompt in the saved session.
        for (id, f, v) in fields {
            let Some(saved) = self.cfg.sessions.iter_mut().find(|s| s.id == id && id != 0) else { continue };
            let what = match f {
                crate::passwords::Field::Username => {
                    saved.username = v.clone();
                    "username"
                }
                crate::passwords::Field::Domain => {
                    saved.domain = v.clone();
                    "domain"
                }
            };
            let name = saved.display_name();
            self.cfg.save();
            self.notify(format!("Saved {what} '{v}' in session {name}"), false);
        }
    }

    /// Run an arbitrary program in a terminal tab, watched as an SSH login to `host`.
    fn open_custom_terminal(&mut self, ctx: &egui::Context, title: String, program: &str, args: &[String], host: String, port: u16, user: String) {
        let id = self.next_tab;
        self.next_tab += 1;
        match Terminal::spawn(ctx, id, program, args, None, None, 2000, vec![]) {
            Ok(term) => {
                let s = Session { kind: SessionType::Ssh, name: title, host, port, username: user, sftp_browser: false, remote_monitoring: false, ..Default::default() };
                self.tabs.push(Tab {
                    id,
                    name: None,
                    kind: TabKind::Term(Box::new(TermTab { term, session: s, sftp: None, monitor: None, auth: AuthWatch::default(), before_global_proxy: None })),
                });
                self.active = self.tabs.len() - 1;
                self.focus_active = true;
            }
            Err(e) => self.notify(format!("{program}: {e}"), true),
        }
    }

    /// Import MobaRust profiles; `passphrase` = None reads it from the OS keyring.
    fn import_mobarust(&mut self, passphrase: Option<String>) {
        let path = crate::mobarust::store_path();
        let data = match std::fs::read(&path) {
            Ok(d) => d,
            Err(e) => return self.notify(format!("MobaRust store not found ({}): {e}", path.display()), true),
        };
        let pass = match passphrase.map(Ok).unwrap_or_else(crate::mobarust::keyring_passphrase) {
            Ok(p) => p,
            Err(e) => {
                self.mobarust_prompt = Some((String::new(), Some(e)));
                return;
            }
        };
        let doc = match crate::mobarust::decrypt(&data, &pass) {
            Ok(d) => d,
            Err(e) => {
                self.mobarust_prompt = Some((String::new(), Some(e)));
                return;
            }
        };
        if self.passwords.vault.is_locked() {
            self.passwords.request_unlock("Unlock your vault to import MobaRust passwords, then run the import again.");
            return;
        }
        let imported = crate::mobarust::convert(&doc);
        let (skipped, notes) = (imported.skipped.len(), imported.notes.len());
        match crate::mobarust::apply(imported, &mut self.cfg, &mut self.passwords.vault) {
            Ok(sum) => {
                self.sidebar = Sidebar::Sessions;
                self.cfg.settings.show_sidebar = true;
                self.notify(
                    format!(
                        "MobaRust import: {} new, {} updated session(s), {} tunnel(s), {} password(s)/passphrase(s){}{}",
                        sum.added,
                        sum.updated,
                        sum.tunnels,
                        sum.secrets,
                        if skipped > 0 { format!(", {skipped} skipped") } else { String::new() },
                        if notes > 0 { format!(" — {notes} note(s), see `rustxterm --import-mobarust --dry-run`") } else { String::new() }
                    ),
                    false,
                );
            }
            Err(e) => self.notify(format!("MobaRust import failed: {e}"), true),
        }
    }

    fn pick_mobaconf(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_title("Import MobaXterm configuration")
            .add_filter("MobaXterm configuration", &["mobaconf", "ini"])
            .set_directory(crate::mobaconf::default_dir())
            .pick_file()
        else {
            return;
        };
        match crate::mobaconf::read(&path, None) {
            Err(crate::mobaconf::ReadError::NeedMaster) => {
                self.mobaconf_prompt = Some(MobaconfPrompt { path, ini: None, stored: 0, master: String::new(), err: None });
            }
            Ok(ini) => {
                let stored = crate::mobaconf::stored_passwords(&ini).len();
                if stored > 0 {
                    self.mobaconf_prompt = Some(MobaconfPrompt { path, ini: Some(ini), stored, master: String::new(), err: None });
                } else {
                    if let Err(e) = self.finish_mobaconf(&ini, None) {
                        self.notify(format!("MobaXterm import failed: {e}"), true);
                    }
                }
            }
            Err(e) => self.notify(format!("MobaXterm import: {e}"), true),
        }
    }

    /// Apply a parsed .mobaconf; `master` = MobaXterm master password (None = skip passwords).
    /// Returns Err(message) when the password is wrong so the dialog can stay open.
    fn finish_mobaconf(&mut self, ini: &crate::mobaconf::Ini, master: Option<&str>) -> Result<(), String> {
        let mut imported = crate::mobaconf::convert(ini);
        if let Some(m) = master {
            if self.passwords.vault.is_locked() {
                self.passwords.request_unlock("Unlock your vault to import the MobaXterm passwords.");
                return Err("Unlock your RustXterm vault first, then press Import again.".into());
            }
            imported.secrets = crate::mobaconf::decrypt_passwords(ini, m, &imported.sessions)?;
        }
        let (skipped, notes) = (imported.skipped.len(), imported.notes.len());
        match crate::mobarust::apply(imported, &mut self.cfg, &mut self.passwords.vault) {
            Ok(sum) => {
                self.sidebar = Sidebar::Sessions;
                self.cfg.settings.show_sidebar = true;
                self.notify(
                    format!(
                        "MobaXterm import: {} new session(s), {} matched existing ones, {} tunnel(s), {} password(s){}{}",
                        sum.added,
                        sum.merged + sum.updated,
                        sum.tunnels,
                        sum.secrets,
                        if skipped > 0 { format!(", {skipped} skipped") } else { String::new() },
                        if notes > 0 { format!(" — {notes} note(s): run `rustxterm --import-mobaconf <file> --dry-run`") } else { String::new() }
                    ),
                    false,
                );
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn mobaconf_dialog(&mut self, ctx: &egui::Context) {
        let Some(p) = &mut self.mobaconf_prompt else { return };
        let mut action: Option<Option<String>> = None; // Some(Some(pw)) import, Some(None) without passwords
        let mut cancel = false;
        egui::Window::new("Import MobaXterm configuration").collapsible(false).resizable(false).anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
            ui.label(RichText::new(p.path.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default()).strong());
            if p.ini.is_some() {
                ui.label(format!(
                    "This export contains {} stored password(s), encrypted with your MobaXterm master password.",
                    p.stored
                ));
                ui.label("Enter it to import the passwords into your RustXterm vault:");
            } else {
                ui.label("This whole export is encrypted with your MobaXterm master password.");
                ui.label("Enter it to import the sessions and passwords:");
            }
            let r = ui.add(egui::TextEdit::singleline(&mut p.master).password(true).hint_text("MobaXterm master password").desired_width(320.0));
            r.request_focus();
            if let Some(e) = &p.err {
                ui.colored_label(theme::RED, e.as_str());
            }
            ui.horizontal(|ui| {
                if ui.add_enabled(!p.master.is_empty(), egui::Button::new("Import")).clicked()
                    || (!p.master.is_empty() && ui.input(|i| i.key_pressed(Key::Enter)))
                {
                    action = Some(Some(p.master.clone()));
                }
                if p.ini.is_some() && ui.button("Import without passwords").clicked() {
                    action = Some(None);
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        if cancel {
            self.mobaconf_prompt = None;
        } else if let Some(master) = action {
            let mut p = self.mobaconf_prompt.take().unwrap();
            let ini = match p.ini.take() {
                Some(ini) => Ok(ini),
                // whole-file encrypted: decrypt it now with the entered master password
                None => crate::mobaconf::read(&p.path, master.as_deref()).map_err(|e| e.to_string()),
            };
            let result = ini.and_then(|ini| {
                let r = self.finish_mobaconf(&ini, master.as_deref());
                p.ini = Some(ini).filter(|_| r.is_err() && p.stored > 0);
                r
            });
            if let Err(e) = result {
                self.mobaconf_prompt = Some(MobaconfPrompt { master: String::new(), err: Some(e), ..p });
            }
        }
    }

    fn mobarust_dialog(&mut self, ctx: &egui::Context) {
        let Some((pass, err)) = &mut self.mobarust_prompt else { return };
        let mut done = None;
        egui::Window::new("Import from MobaRust").collapsible(false).resizable(false).anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
            if let Some(e) = err {
                ui.colored_label(theme::ORANGE, e.as_str());
            }
            ui.label("Enter MobaRust's master (recovery) passphrase:");
            let r = ui.add(egui::TextEdit::singleline(pass).password(true).desired_width(360.0));
            r.request_focus();
            ui.horizontal(|ui| {
                if ui.button("Import").clicked() || ui.input(|i| i.key_pressed(Key::Enter)) {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    done = Some(false);
                }
            });
        });
        if let Some(ok) = done {
            let (pass, _) = self.mobarust_prompt.take().unwrap();
            if ok {
                self.import_mobarust(Some(pass));
            }
        }
    }

    fn start_tunnel(&mut self, ctx: &egui::Context, i: usize) {
        let Some(t) = self.cfg.tunnels.get(i).cloned() else { return };
        let id = self.next_tab;
        self.next_tab += 1;
        let args = session::tunnel_args(&t);
        match Terminal::spawn(ctx, id, "ssh", &args, None, None, 1000, vec![]) {
            Ok(term) => {
                let s = Session {
                    kind: SessionType::Ssh,
                    name: format!("⇄ {}", if t.name.is_empty() { "tunnel" } else { &t.name }),
                    host: t.ssh_host.clone(),
                    port: if t.ssh_port == 0 { 22 } else { t.ssh_port },
                    username: t.ssh_user.clone(),
                    ..Default::default()
                };
                self.tabs.push(Tab {
                    id,
                    name: None,
                    kind: TabKind::Term(Box::new(TermTab { term, session: s, sftp: None, monitor: None, auth: AuthWatch::default(), before_global_proxy: None })),
                });
                self.tunnels.running.insert(i, id);
                self.notify(format!("Tunnel '{}' started — enter the password in its tab if asked", t.name), false);
            }
            Err(e) => self.notify(format!("Tunnel failed: {e}"), true),
        }
    }

    fn stop_tunnel(&mut self, i: usize) {
        if let Some(id) = self.tunnels.running.remove(&i) {
            if let Some(idx) = self.tabs.iter().position(|t| t.id == id) {
                self.close_tab(idx);
            }
        }
    }

    fn tunnel_running(&self, i: usize) -> bool {
        self.tunnels
            .running
            .get(&i)
            .and_then(|id| self.tabs.iter().find(|t| t.id == *id))
            .and_then(|t| t.term())
            .is_some_and(|t| !t.term.exited)
    }

    fn save_output(&mut self, idx: usize) {
        let Some(tt) = self.tabs.get(idx).and_then(|t| t.term()) else { return };
        let text = tt.term.contents();
        let name = format!("{}.txt", tt.session.display_name().replace(['/', '@', ' '], "_"));
        if let Some(p) = rfd::FileDialog::new().set_file_name(name).save_file() {
            match std::fs::write(&p, text) {
                Ok(_) => self.notify(format!("Saved to {}", p.display()), false),
                Err(e) => self.notify(e.to_string(), true),
            }
        }
    }

    // ------------------------------------------------------------ shortcuts

    /// Esc closes the topmost pop-up (small dialogs before windows). Returns true if
    /// something was closed — the key is then consumed so the terminal doesn't get it.
    fn close_top_popup(&mut self) -> bool {
        if self.passwords.modal_open() {
            return self.passwords.close_top();
        }
        if self.keys.modal_open() {
            return self.keys.close_top();
        }
        if self.mobarust_prompt.take().is_some()
            || self.mobaconf_prompt.take().is_some()
            || self.macro_edit.take().is_some()
            || self.rename.take().is_some()
            || self.tunnels.edit.take().is_some()
            || self.editor.take().is_some()
        {
            return true;
        }
        if self.find.take().is_some() {
            self.find_hits = None;
            return true;
        }
        for open in [
            &mut self.settings_open,
            &mut self.proxy_open,
            &mut self.about_open,
            &mut self.tunnels.open,
            &mut self.scanner.open,
            &mut self.ports.open,
            &mut self.http.open,
        ] {
            if *open {
                *open = false;
                return true;
            }
        }
        self.keys.close_top() || self.passwords.close_top()
    }

    fn shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.key_pressed(Key::Escape) && i.modifiers.is_none()) && self.close_top_popup() {
            ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, Key::Escape));
            self.focus_active = true;
        }
        let cs = egui::Modifiers::CTRL | egui::Modifiers::SHIFT;
        let consume = |m: egui::Modifiers, k: Key| ctx.input_mut(|i| i.consume_key(m, k));
        if consume(cs, Key::T) {
            self.open_local(ctx);
        }
        if consume(cs, Key::N) {
            self.new_session_dialog();
        }
        if consume(cs, Key::W) {
            self.close_tab(self.active);
        }
        if consume(cs, Key::F) {
            self.find = Some(String::new());
        }
        if consume(cs, Key::M) {
            self.toggle_multiexec();
        }
        if consume(egui::Modifiers::CTRL, Key::Tab) || consume(cs, Key::ArrowRight) {
            self.active = (self.active + 1) % self.tabs.len();
            self.focus_active = true;
        }
        if consume(cs, Key::Tab) || consume(cs, Key::ArrowLeft) {
            self.active = (self.active + self.tabs.len() - 1) % self.tabs.len();
            self.focus_active = true;
        }
        if consume(egui::Modifiers::NONE, Key::F11) {
            self.fullscreen = !self.fullscreen;
            ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(self.fullscreen));
        }
    }

    fn toggle_multiexec(&mut self) {
        self.multiexec = !self.multiexec;
        if self.multiexec && self.split == Split::Single {
            self.split = Split::Grid;
        }
        self.focus_active = true;
    }

    fn new_session_dialog(&mut self) {
        self.editor = Some(SessionEditor { session: Session::default(), proxy_password: String::new(), is_new: true, page: EditPage::Advanced });
    }

    // ------------------------------------------------------------ menu + ribbon

    fn tools_menu(&mut self, ui: &mut egui::Ui) {
        if ui.button("🔎  Network scanner").clicked() {
            self.scanner.open = true;
            ui.close();
        }
        if ui.button("🔌  Network ports (listening)").clicked() {
            self.ports.open = true;
            self.ports.refresh();
            ui.close();
        }
        if ui.button("⇄  SSH tunnels (port forwarding)").clicked() {
            self.tunnels.open = true;
            ui.close();
        }
        if ui.button("📝  Text editor").clicked() {
            self.open_editor();
            ui.close();
        }
        if ui.button("🗝  SSH key generator").clicked() {
            self.keys.show_generator();
            ui.close();
        }
        if ui.button("🔒  Password manager").clicked() {
            self.passwords.open = true;
            ui.close();
        }
        if ui.button("🖧  HTTP file server").clicked() {
            self.http.open = true;
            ui.close();
        }
        ui.separator();
        let ctx = ui.ctx().clone();
        for (label, cmd) in [
            ("📊  Process explorer (top)", "top"),
            ("🌐  Ping 8.8.8.8", "ping 8.8.8.8"),
            ("🛰  Traceroute", "traceroute 1.1.1.1"),
            ("💽  Disk usage", "df -h; echo; lsblk"),
        ] {
            if ui.button(label).clicked() {
                let s = Session {
                    kind: SessionType::Shell,
                    name: label.split_whitespace().skip(1).collect::<Vec<_>>().join(" "),
                    command: cmd.into(),
                    ..Default::default()
                };
                self.open_session(&ctx, s);
                ui.close();
            }
        }
    }

    fn open_editor(&mut self) {
        let id = self.next_tab;
        self.next_tab += 1;
        self.tabs.push(Tab { id, name: None, kind: TabKind::Editor(Editor::new()) });
        self.active = self.tabs.len() - 1;
    }

    fn ribbon(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("ribbon")
            .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(Margin::symmetric(6, 4)).stroke(Stroke::new(1.0_f32, theme::BORDER)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    if ribbon_button(ui, "🖥", "Session", false).on_hover_text("New session").clicked() {
                        self.new_session_dialog();
                    }
                    if ribbon_button(ui, "🖧", "Servers", self.http.is_running()).clicked() {
                        self.http.open = true;
                    }
                    let r = ribbon_button(ui, "🔧", "Tools", false);
                    egui::Popup::menu(&r).show(|ui| self.tools_menu(ui));
                    if ribbon_button(ui, "📑", "Sessions", self.sidebar == Sidebar::Sessions && self.cfg.settings.show_sidebar).clicked() {
                        self.toggle_sidebar(Sidebar::Sessions);
                    }
                    if ribbon_button(ui, "👁", "View", false).on_hover_text("Toggle side panel").clicked() {
                        self.cfg.settings.show_sidebar = !self.cfg.settings.show_sidebar;
                    }
                    let r = ribbon_button(ui, "◫", "Split", self.split != Split::Single);
                    egui::Popup::menu(&r).show(|ui| {
                        ui.radio_value(&mut self.split, Split::Single, "▭  Single");
                        ui.radio_value(&mut self.split, Split::Vertical, "◫  2 terminals, vertical");
                        ui.radio_value(&mut self.split, Split::Horizontal, "⊟  2 terminals, horizontal");
                        ui.radio_value(&mut self.split, Split::Grid, "⊞  4 terminals");
                    });
                    if ribbon_button(ui, "⌨", "MultiExec", self.multiexec)
                        .on_hover_text("Type in all terminals at once (Ctrl+Shift+M)")
                        .clicked()
                    {
                        self.toggle_multiexec();
                    }
                    if ribbon_button(ui, "⇄", "Tunneling", !self.tunnels.running.is_empty()).clicked() {
                        self.tunnels.open = true;
                    }
                    if ribbon_button(ui, "⏺", "Macros", self.recording.is_some()).clicked() {
                        self.toggle_sidebar(Sidebar::Macros);
                    }
                    let p = &self.cfg.settings.proxy;
                    let hover = if !p.configured() {
                        "Proxy for servers in Iran — click to set up".to_string()
                    } else {
                        let target = if p.kind == crate::config::ProxyKind::Xray {
                            String::new()
                        } else {
                            format!(" {}:{}", p.host.trim(), p.port)
                        };
                        format!(
                            "{}{target} for servers in Iran: {}\nClick to turn {} · right-click to configure",
                            p.kind.label(),
                            if p.enabled { "on" } else { "off" },
                            if p.enabled { "off" } else { "on" }
                        )
                    };
                    let r = ribbon_button(ui, "🌐", "Proxy", p.enabled && p.configured()).on_hover_text(hover);
                    if r.secondary_clicked() || (r.clicked() && !p.configured()) {
                        self.proxy_open = true;
                    } else if r.clicked() {
                        let p = &mut self.cfg.settings.proxy;
                        p.enabled = !p.enabled;
                        let msg = if p.enabled { "Proxy on for servers in Iran (new connections)" } else { "Proxy off" };
                        self.cfg.save();
                        self.notify(msg, false);
                    }
                    if ribbon_button(ui, "⚙", "Settings", false).clicked() {
                        self.settings_open = true;
                    }
                    if ribbon_button(ui, "❓", "Help", false).clicked() {
                        self.about_open = true;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ribbon_button(ui, "⏻", "Exit", false).clicked() {
                            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                        let xok = std::env::var("DISPLAY").is_ok();
                        ribbon_button(ui, "✖", "X server", xok).on_hover_text(if xok {
                            "X server available (native)"
                        } else {
                            "No DISPLAY — X11 forwarding unavailable"
                        });
                    });
                });
            });
    }

    fn toggle_sidebar(&mut self, s: Sidebar) {
        if self.sidebar == s && self.cfg.settings.show_sidebar {
            self.cfg.settings.show_sidebar = false;
        } else {
            self.sidebar = s;
            self.cfg.settings.show_sidebar = true;
        }
    }

    // ------------------------------------------------------------ sidebar

    fn sidebar(&mut self, ctx: &egui::Context) {
        // vertical tab strip (rotated labels, like MobaXterm)
        egui::SidePanel::left("strip")
            .exact_width(24.0)
            .resizable(false)
            .frame(egui::Frame::new().fill(theme::BG))
            .show(ctx, |ui| {
                ui.add_space(4.0);
                for (s, label) in [(Sidebar::Sessions, "Sessions"), (Sidebar::Tools, "Tools"), (Sidebar::Macros, "Macros"), (Sidebar::Sftp, "Sftp")] {
                    let galley = ui.painter().layout_no_wrap(label.into(), FontId::proportional(12.0), theme::TEXT);
                    let h = galley.size().x + 18.0;
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(24.0, h), Sense::click());
                    let active = self.sidebar == s && self.cfg.settings.show_sidebar;
                    let fill = if active {
                        theme::PANEL
                    } else if resp.hovered() {
                        theme::PANEL_LIGHT
                    } else {
                        theme::BG
                    };
                    ui.painter().rect_filled(rect.shrink2(Vec2::new(1.0, 1.0)), CornerRadius { nw: 4, sw: 4, ne: 0, se: 0 }, fill);
                    if active {
                        ui.painter().vline(rect.left() + 1.0, rect.y_range(), Stroke::new(2.0_f32, theme::ACCENT));
                    }
                    let color = if active { theme::ACCENT } else { theme::TEXT_DIM };
                    let galley = ui.painter().layout_no_wrap(label.into(), FontId::proportional(12.0), color);
                    let pos = egui::pos2(rect.center().x - galley.size().y / 2.0, rect.bottom() - 9.0);
                    ui.painter().add(egui::epaint::TextShape::new(pos, galley, color).with_angle(-std::f32::consts::FRAC_PI_2));
                    if resp.clicked() {
                        self.toggle_sidebar(s);
                    }
                }
            });
        if !self.cfg.settings.show_sidebar {
            return;
        }
        egui::SidePanel::left("sidebar")
            .default_width(270.0)
            .width_range(180.0..=600.0)
            .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(Margin::same(6)))
            .show(ctx, |ui| {
                self.connect_bar(ui, f32::INFINITY, "connect_bar", false);
                ui.add_space(4.0);
                match self.sidebar {
                    Sidebar::Sessions => self.sessions_panel(ui),
                    Sidebar::Tools => self.tools_panel(ui),
                    Sidebar::Macros => self.macros_panel(ui),
                    Sidebar::Sftp => self.sftp_panel(ui),
                }
            });
    }

    /// One bar: typing filters the sessions, Enter connects. The sidebar and the Home tab
    /// each show it; on Home it takes every keystroke nothing else is waiting for.
    fn connect_bar(&mut self, ui: &mut egui::Ui, width: f32, id: &str, grab_typing: bool) {
        let ctx = ui.ctx().clone();
        let id = egui::Id::new(id);
        if grab_typing && !self.dialog_open() && ctx.memory(|m| m.focused().is_none()) {
            ctx.memory_mut(|m| m.request_focus(id));
        }
        let r = ui.add(egui::TextEdit::singleline(&mut self.filter).id(id).hint_text("🔍 Filter or connect… (user@host:port)").desired_width(width));
        if r.changed() && !self.filter.is_empty() {
            self.sidebar = Sidebar::Sessions; // the results live in this tab
        }
        let (enter, esc) = ui.input(|i| (i.key_pressed(Key::Enter), i.key_pressed(Key::Escape)));
        if r.lost_focus() && esc {
            self.filter.clear();
        }
        if r.lost_focus() && enter {
            let q = std::mem::take(&mut self.filter);
            match session::enter_target(&self.cfg.sessions, &q) {
                Some(i) => {
                    let s = self.cfg.sessions[i].clone();
                    self.open_session(&ctx, s);
                }
                None => {
                    if let Some(s) = session::quick_connect(&q) {
                        self.open_session(&ctx, s);
                    }
                }
            }
        }
    }

    fn dialog_open(&self) -> bool {
        self.editor.is_some()
            || self.macro_edit.is_some()
            || self.rename.is_some()
            || self.tunnels.edit.is_some()
            || self.find.is_some()
            || self.mobarust_prompt.is_some()
            || self.mobaconf_prompt.is_some()
            || self.passwords.modal_open()
            || self.keys.modal_open()
    }

    fn sessions_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("➕ New").clicked() {
                self.new_session_dialog();
            }
            if ui.button("💻 Local").clicked() {
                self.open_local(ui.ctx());
            }
            ui.menu_button("📥 Import", |ui| {
                if ui.button("MobaXterm configuration (.mobaconf / .ini)…").clicked() {
                    self.pick_mobaconf();
                    ui.close();
                }
                if ui.button("MobaRust profiles").clicked() {
                    self.import_mobarust(None);
                    ui.close();
                }
            });
        });
        ui.separator();
        let hits = session::search(&self.cfg.sessions, &self.filter);
        let filtering = !self.filter.trim().is_empty();
        // highlighted row = what Enter will open
        let enter_target = session::enter_target(&self.cfg.sessions, &self.filter);
        let mut folders: Vec<String> = self.cfg.sessions.iter().map(|s| s.folder.clone()).collect();
        folders.sort();
        folders.dedup();
        let mut open: Vec<Session> = vec![];
        let mut edit: Option<usize> = None;
        let mut dup: Option<usize> = None;
        let mut del: Vec<u64> = vec![];
        let mut moved: Option<(Vec<u64>, String, Option<u64>)> = None;
        let mut clicked: Option<u64> = None;
        let mut visible: Vec<u64> = vec![];
        if let Some(ids) = self.confirm_session_delete.clone() {
            ui.horizontal(|ui| {
                ui.colored_label(theme::RED, format!("Delete {} sessions?", ids.len()));
                if ui.button("Yes").clicked() {
                    self.cfg.sessions.retain(|s| !ids.contains(&s.id));
                    self.cfg.save();
                    self.confirm_session_delete = None;
                }
                if ui.button("No").clicked() {
                    self.confirm_session_delete = None;
                }
            });
        }
        let panel = ui.max_rect();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            let root = egui::CollapsingHeader::new(RichText::new("⭐ User sessions").strong()).default_open(true).open(filtering.then_some(true)).show(ui, |ui| {
                for folder in &folders {
                    let items: Vec<(usize, &Session)> = self
                        .cfg
                        .sessions
                        .iter()
                        .enumerate()
                        .filter(|(_, s)| &s.folder == folder)
                        .filter(|(i, _)| hits.contains(i))
                        .collect();
                    if items.is_empty() {
                        continue;
                    }
                    let moved = &mut moved;
                    let mut body = |ui: &mut egui::Ui| {
                        for (n, &(i, s)) in items.iter().enumerate() {
                            visible.push(s.id);
                            let sel = self.session_sel.contains(&s.id);
                            let many = sel && self.session_sel.len() > 1;
                            let r = ui.add(
                                egui::Button::selectable(sel || enter_target == Some(i), format!("{}  {}", s.kind.icon(), s.display_name()))
                                    .sense(Sense::click_and_drag())
                                    .min_size(Vec2::new(ui.available_width(), 0.0)),
                            );
                            // a selected row brings the rest of the selection along
                            if r.dragged() {
                                r.dnd_set_drag_payload(if many {
                                    let ids = self.cfg.sessions.iter().map(|x| x.id).filter(|id| self.session_sel.contains(id)).collect();
                                    SessionDrag { ids, name: format!("{} sessions", self.session_sel.len()) }
                                } else {
                                    SessionDrag { ids: vec![s.id], name: s.display_name() }
                                });
                            }
                            // upper half of a row inserts above it, lower half below
                            let lower = ui.ctx().pointer_latest_pos().is_some_and(|p| p.y > r.rect.center().y);
                            if r.dnd_hover_payload::<SessionDrag>().is_some_and(|d| !d.ids.contains(&s.id)) {
                                let y = if lower { r.rect.bottom() } else { r.rect.top() };
                                ui.painter().hline(r.rect.x_range(), y, egui::Stroke::new(2.0_f32, theme::ACCENT));
                            }
                            if let Some(d) = r.dnd_release_payload::<SessionDrag>() {
                                if !d.ids.contains(&s.id) {
                                    let next = items[n + 1..].iter().map(|(_, x)| x.id).find(|x| !d.ids.contains(x));
                                    *moved = Some((d.ids.clone(), s.folder.clone(), if lower { next } else { Some(s.id) }));
                                }
                            }
                            let r = r.on_hover_text(format!("{} · {}:{}", s.kind.label(), s.host, s.port));
                            if r.clicked() || (r.secondary_clicked() && !sel) {
                                clicked = Some(s.id);
                            }
                            if r.double_clicked() {
                                open = vec![s.clone()];
                            }
                            r.context_menu(|ui| {
                                let count = self.session_sel.len();
                                if ui.button(if many { format!("▶  Connect {count} sessions") } else { "▶  Connect".to_string() }).clicked() {
                                    open = if many { self.cfg.sessions.iter().filter(|x| self.session_sel.contains(&x.id)).cloned().collect() } else { vec![s.clone()] };
                                    ui.close();
                                }
                                if !many && ui.button("✏  Edit session").clicked() {
                                    edit = Some(i);
                                    ui.close();
                                }
                                if !many && ui.button("⧉  Duplicate").clicked() {
                                    dup = Some(i);
                                    ui.close();
                                }
                                if ui.button(if many { format!("🗑  Delete {count} sessions") } else { "🗑  Delete".to_string() }).clicked() {
                                    del = if many { self.session_sel.iter().copied().collect() } else { vec![s.id] };
                                    ui.close();
                                }
                            });
                        }
                    };
                    if folder.is_empty() {
                        body(ui);
                    } else {
                        let c = egui::CollapsingHeader::new(format!("📁 {folder}")).default_open(true).open(filtering.then_some(true)).show(ui, body);
                        if let Some(ids) = dropped_on_header(ui, &c.header_response) {
                            *moved = Some((ids, folder.clone(), None));
                        }
                    }
                }
                if filtering && hits.is_empty() {
                    ui.label(RichText::new(format!("No saved session matches.\nPress Enter to connect to {}", self.filter.trim())).color(theme::TEXT_DIM));
                } else if self.cfg.sessions.is_empty() {
                    ui.label(RichText::new("No saved sessions yet.\nClick ➕ New to create one.").color(theme::TEXT_DIM));
                }
            });
            if let Some(ids) = dropped_on_header(ui, &root.header_response) {
                moved = Some((ids, String::new(), None));
            }
        });
        if let Some(d) = egui::DragAndDrop::payload::<SessionDrag>(ui.ctx()) {
            crate::dnd::ghost(ui.ctx(), &d.name);
            // Not over a row: the empty part of the list means top level, the terminal area opens it.
            if ui.input(|i| i.pointer.any_released()) {
                let at = ui.ctx().pointer_latest_pos();
                if at.is_some_and(|p| panel.contains(p)) {
                    moved = Some((d.ids.clone(), String::new(), None));
                } else if at.is_some_and(|p| ui.ctx().screen_rect().contains(p)) {
                    open = self.cfg.sessions.iter().filter(|s| d.ids.contains(&s.id)).cloned().collect();
                }
                egui::DragAndDrop::clear_payload(ui.ctx());
            }
        }
        // rows hidden by the filter or a closed folder must not be acted on unseen
        self.session_sel.retain(|id| visible.contains(id));
        if let Some(id) = clicked {
            let m = ui.input(|i| i.modifiers);
            crate::sftp::select_row(&mut self.session_sel, &mut self.session_anchor, &visible, &id, m.ctrl || m.command, m.shift);
        }
        if let Some((ids, folder, before)) = moved {
            let mut changed = false;
            for id in ids {
                changed |= session::move_session(&mut self.cfg.sessions, id, &folder, before);
            }
            if changed {
                self.cfg.save();
            }
        }
        for s in open {
            self.open_session(ui.ctx(), s);
        }
        if let Some(i) = edit {
            self.editor = Some(SessionEditor { session: self.cfg.sessions[i].clone(), proxy_password: String::new(), is_new: false, page: EditPage::Advanced });
        }
        if let Some(i) = dup {
            let mut s = self.cfg.sessions[i].clone();
            s.id = self.cfg.alloc_id();
            s.name = format!("{} (copy)", s.display_name());
            self.cfg.sessions.push(s);
            self.cfg.save();
        }
        match del.len() {
            0 => {}
            1 => {
                self.cfg.sessions.retain(|s| s.id != del[0]);
                self.cfg.save();
            }
            _ => self.confirm_session_delete = Some(del),
        }
    }

    fn tools_panel(&mut self, ui: &mut egui::Ui) {
        if ui.add(egui::Button::new("⚙  Configuration").min_size(Vec2::new(ui.available_width(), 24.0))).clicked() {
            self.settings_open = true;
        }
        ui.add_space(6.0);
        ui.label(RichText::new("Network").strong().color(theme::ACCENT));
        let item = |ui: &mut egui::Ui, l: &str| ui.add(egui::Button::new(l).min_size(Vec2::new(ui.available_width(), 24.0))).clicked();
        if item(ui, "🔎  Network scanner") {
            self.scanner.open = true;
        }
        if item(ui, "🔌  Listening ports") {
            self.ports.open = true;
            self.ports.refresh();
        }
        if item(ui, "⇄  SSH tunnels") {
            self.tunnels.open = true;
        }
        if item(ui, "🖧  HTTP file server") {
            self.http.open = true;
        }
        ui.add_space(6.0);
        ui.label(RichText::new("Office").strong().color(theme::ACCENT));
        ui.add_space(6.0);
        ui.label(RichText::new("Security").strong().color(theme::ACCENT));
        if item(ui, "🔒  Password manager") {
            self.passwords.open = true;
        }
        if item(ui, "🗝  SSH keys & agent") {
            self.keys.show();
        }
        if item(ui, "✨  SSH key generator") {
            self.keys.show_generator();
        }
        if item(ui, "📝  Text editor") {
            self.open_editor();
        }
        ui.add_space(6.0);
        ui.label(RichText::new("System").strong().color(theme::ACCENT));
        let ctx = ui.ctx().clone();
        for (l, cmd) in [("📊  Process explorer", "top"), ("💽  Disks", "df -h; echo; lsblk"), ("🧾  System log", "journalctl -f -n 200")] {
            if item(ui, l) {
                let s = Session { kind: SessionType::Shell, name: l.split_once("  ").map(|x| x.1).unwrap_or(l).into(), command: cmd.into(), ..Default::default() };
                self.open_session(&ctx, s);
            }
        }
    }

    fn stop_recording(&mut self) {
        if let Some(text) = self.recording.take() {
            if !text.is_empty() {
                self.macro_edit = Some((None, Macro { name: format!("Recorded macro {}", self.cfg.macros.len() + 1), text }));
            }
        }
    }

    fn macros_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("➕ New").clicked() {
                self.macro_edit = Some((None, Macro::default()));
            }
            if self.recording.is_none() {
                if ui.button(RichText::new("⏺ Record").color(theme::RED)).clicked() {
                    self.recording = Some(String::new());
                    self.focus_active = true;
                }
            } else if ui.button("⏹ Stop").clicked() {
                self.stop_recording();
            }
        });
        if let Some(r) = &self.recording {
            ui.colored_label(theme::RED, format!("● Recording… {} bytes", r.len()));
        }
        ui.separator();
        let mut play = None;
        let mut edit = None;
        let mut del = None;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            for (i, m) in self.cfg.macros.iter().enumerate() {
                ui.horizontal(|ui| {
                    if ui.small_button("▶").on_hover_text("Play in active terminal (all if MultiExec)").clicked() {
                        play = Some(i);
                    }
                    let r = ui.add(egui::Label::new(&m.name).sense(Sense::click())).on_hover_text(&m.text);
                    if r.double_clicked() {
                        play = Some(i);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button("🗑").clicked() {
                            del = Some(i);
                        }
                        if ui.small_button("✏").clicked() {
                            edit = Some(i);
                        }
                    });
                });
            }
        });
        if let Some(i) = play {
            self.play_macro(i);
        }
        if let Some(i) = edit {
            self.macro_edit = Some((Some(i), self.cfg.macros[i].clone()));
        }
        if let Some(i) = del {
            self.cfg.macros.remove(i);
            self.cfg.save();
        }
    }

    fn sftp_panel(&mut self, ui: &mut egui::Ui) {
        let mut cd = None;
        match self.tabs.get_mut(self.active).map(|t| &mut t.kind) {
            Some(TabKind::Term(t)) if t.sftp.is_some() => {
                let b = t.sftp.as_mut().unwrap();
                ui.label(RichText::new(format!("🗄 {}", b.target.destination)).strong().color(theme::ACCENT));
                b.ui(ui, &mut self.dnd);
                cd = b.follow_cd.take();
            }
            _ => {
                ui.add_space(20.0);
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new("🗄").size(36.0).color(theme::TEXT_DIM));
                    ui.label(RichText::new("Remote file browser").strong());
                    ui.label(RichText::new("Open an SSH session — its files appear here automatically.").color(theme::TEXT_DIM));
                });
            }
        }
        if let Some(dir) = cd {
            let cmd = format!("cd {}\r", crate::sftp::quote(&dir));
            self.send_to_targets(cmd.as_bytes(), None);
            self.focus_active = true;
        }
    }

    // ------------------------------------------------------------ tabs + content

    fn tab_bar(&mut self, ui: &mut egui::Ui) {
        let mut close = None;
        let mut dup = None;
        let mut close_others = None;
        egui::ScrollArea::horizontal().id_salt("tabs").scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                for i in 0..self.tabs.len() {
                    let tab = &self.tabs[i];
                    let active = i == self.active;
                    let exited = tab.term().is_some_and(|t| t.term.exited);
                    let fill = if active { theme::PANEL_LIGHT } else { theme::PANEL };
                    let title = {
                        let t = tab.title();
                        if t.chars().count() > 28 { format!("{}…", t.chars().take(27).collect::<String>()) } else { t }
                    };
                    let color = if exited { theme::TEXT_DIM } else if active { Color32::WHITE } else { theme::TEXT };
                    let num = if matches!(tab.kind, TabKind::Home) { String::new() } else { format!("{i}. ") };
                    let inner = egui::Frame::new()
                        .fill(fill)
                        .corner_radius(CornerRadius { nw: 5, ne: 5, sw: 0, se: 0 })
                        .inner_margin(Margin { left: 8, right: 4, top: 4, bottom: 4 })
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                let ic = if exited { "⏹" } else { tab.icon() };
                                ui.label(RichText::new(ic).color(if active { theme::ACCENT } else { theme::TEXT_DIM }));
                                ui.add(egui::Label::new(RichText::new(format!("{num}{title}")).color(color)).selectable(false));
                                // The ✖ is only drawn here; clicks are resolved on the whole-tab
                                // response below (which sits on top and would swallow a button).
                                (!matches!(tab.kind, TabKind::Home) || self.tabs.len() > 1).then(|| {
                                    let (xr, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                                    xr
                                })
                            })
                            .inner
                        });
                    let close_rect = inner.inner;
                    let resp = inner.response;
                    if active {
                        ui.painter().hline(resp.rect.x_range(), resp.rect.top() + 1.0, Stroke::new(2.0_f32, theme::ACCENT));
                    }
                    let resp = ui.interact(resp.rect, ui.id().with(("tab", tab.id)), Sense::click());
                    let resp = if let Some(tt) = tab.term() {
                        resp.on_hover_text(tt.term.title.clone().unwrap_or_else(|| tt.session.display_name()))
                    } else {
                        resp
                    };
                    if let Some(xr) = close_rect {
                        let hot = resp.hover_pos().is_some_and(|p| xr.contains(p));
                        if hot {
                            ui.painter().rect_filled(xr, 3.0, theme::HOVER);
                        }
                        ui.painter().text(
                            xr.center(),
                            egui::Align2::CENTER_CENTER,
                            "✖",
                            FontId::proportional(10.0),
                            if hot { theme::RED } else { theme::TEXT_DIM },
                        );
                    }
                    let on_close = close_rect.zip(resp.interact_pointer_pos().or(resp.hover_pos())).is_some_and(|(xr, p)| xr.contains(p));
                    if resp.clicked() && on_close {
                        close = Some(i);
                    } else if resp.clicked() {
                        self.active = i;
                        self.focus_active = true;
                    }
                    if resp.middle_clicked() {
                        close = Some(i);
                    }
                    resp.context_menu(|ui| {
                        if ui.button("✏  Rename tab").clicked() {
                            self.rename = Some((i, self.tabs[i].title()));
                            ui.close();
                        }
                        if self.tabs[i].term().is_some() && ui.button("⧉  Duplicate tab").clicked() {
                            dup = Some(i);
                            ui.close();
                        }
                        if ui.button("✖  Close tab").clicked() {
                            close = Some(i);
                            ui.close();
                        }
                        if ui.button("✖  Close all other tabs").clicked() {
                            close_others = Some(i);
                            ui.close();
                        }
                    });
                }
                if ui.add(egui::Button::new(RichText::new(" ➕ ").color(theme::TEXT_DIM)).frame(false)).on_hover_text("New local terminal").clicked() {
                    self.open_local(ui.ctx());
                }
            });
        });
        if let Some(i) = close {
            self.close_tab(i);
        }
        if let Some(i) = dup {
            if let Some(s) = self.tabs[i].term().map(|t| t.reconnect_session()) {
                self.open_session(ui.ctx(), s);
            }
        }
        if let Some(i) = close_others {
            let keep = self.tabs[i].id;
            self.tabs.retain(|t| t.id == keep || matches!(t.kind, TabKind::Home));
            self.active = self.tabs.iter().position(|t| t.id == keep).unwrap_or(0);
        }
    }

    fn home(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        ui.painter().rect_filled(ui.max_rect(), 0.0, theme::BG);
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(40.0);
                ui.label(RichText::new("⌨").size(56.0).color(theme::ACCENT));
                ui.label(RichText::new(APP_NAME).size(34.0).strong().color(Color32::WHITE));
                ui.label(RichText::new("Enhanced terminal with SSH, SFTP, tunnels, macros & more").color(theme::TEXT_DIM));
                ui.add_space(24.0);
                ui.horizontal(|ui| {
                    let w = 440.0;
                    ui.add_space(((ui.available_width() - w) / 2.0).max(0.0));
                    if big_button(ui, "💻", "Start local terminal").clicked() {
                        self.open_local(&ctx);
                    }
                    ui.add_space(16.0);
                    if big_button(ui, "🖥", "New session").clicked() {
                        self.new_session_dialog();
                    }
                });
                ui.add_space(20.0);
                self.connect_bar(ui, 440.0, "home_connect_bar", true);
                ui.add_space(16.0);
                let filtering = !self.filter.trim().is_empty();
                let enter_target = session::enter_target(&self.cfg.sessions, &self.filter);
                let shown: Vec<Session> = if filtering {
                    session::search(&self.cfg.sessions, &self.filter).into_iter().map(|i| self.cfg.sessions[i].clone()).collect()
                } else {
                    self.cfg.recent.iter().filter_map(|id| self.cfg.sessions.iter().find(|s| s.id == *id).cloned()).collect()
                };
                ui.label(RichText::new(if filtering { "Matching sessions" } else { "Recent sessions" }).strong().color(theme::ACCENT));
                ui.add_space(4.0);
                if shown.is_empty() {
                    let text = if filtering { format!("No saved session matches.\nPress Enter to connect to {}", self.filter.trim()) } else { "No sessions yet".to_string() };
                    ui.label(RichText::new(text).color(theme::TEXT_DIM));
                }
                for s in shown {
                    let top = enter_target.is_some_and(|i| self.cfg.sessions[i].id == s.id);
                    let r = ui.add(
                        egui::Button::new(format!("{}  {}   ({})", s.kind.icon(), s.display_name(), s.kind.label()))
                            .min_size(Vec2::new(440.0, 26.0))
                            .fill(if top { theme::SELECTION } else { theme::PANEL }),
                    );
                    if r.clicked() {
                        self.filter.clear();
                        self.open_session(&ctx, s);
                    }
                }
            });
        });
    }

    /// Files dropped from another application go to the active SSH tab's remote folder;
    /// a terminal without a file browser gets their paths typed, as a terminal would.
    fn handle_file_drops(&mut self, ctx: &egui::Context) {
        for drop in self.dnd.take_drops(ctx) {
            let Some(tt) = self.tabs.get_mut(self.active).and_then(|t| match &mut t.kind {
                TabKind::Term(t) => Some(t),
                _ => None,
            }) else {
                self.notify("Open a session first, then drop files on it", true);
                continue;
            };
            match &mut tt.sftp {
                Some(b) => {
                    let pos = drop.pos.filter(|_| self.sidebar == Sidebar::Sftp);
                    match b.upload_drop(ctx, drop.paths, pos) {
                        Ok(()) => self.sidebar = Sidebar::Sftp,
                        Err(e) => self.notify(e, true),
                    }
                }
                None => {
                    let quoted: Vec<String> = drop.paths.iter().map(|p| crate::sftp::quote(&p.display().to_string())).collect();
                    tt.term.paste(&quoted.join(" "));
                    self.focus_active = true;
                }
            }
        }
    }

    /// Passes an outside drag to the file browser, and says where a drop will go.
    fn file_drag_hint(&mut self, ctx: &egui::Context) {
        let hover = self.dnd.hover(ctx);
        let sftp_shown = self.sidebar == Sidebar::Sftp;
        let term = self.tabs.get_mut(self.active).and_then(|t| match &mut t.kind {
            TabKind::Term(t) => Some(t),
            _ => None,
        });
        let hint = match term {
            Some(t) => match &mut t.sftp {
                Some(b) => {
                    b.drop_hover = hover.flatten().filter(|_| sftp_shown);
                    let dir = b.drop_dir(b.drop_hover);
                    format!("Drop to upload to {}", dir.rsplit('/').find(|c| !c.is_empty()).unwrap_or("/"))
                }
                None => "Drop to paste the file paths".to_string(),
            },
            None => "Open a session first".to_string(),
        };
        if hover.is_some() {
            crate::dnd::hint(ctx, &hint);
        }
    }

    fn central(&mut self, ctx: &egui::Context) {
        // Transparent so terminals can honour Alacritty's window.opacity; every other
        // tab kind paints its own background.
        egui::CentralPanel::default().frame(egui::Frame::new().fill(Color32::TRANSPARENT)).show(ctx, |ui| {
            let header = egui::Frame::new().fill(theme::PANEL).inner_margin(Margin { left: 4, right: 4, top: 4, bottom: 0 }).show(ui, |ui| {
                ui.set_width(ui.available_width());
                self.tab_bar(ui);
                if let Some(f) = &mut self.find {
                    let mut close = false;
                    let mut go = false;
                    ui.horizontal(|ui| {
                        ui.label("🔍 Find:");
                        let r = ui.text_edit_singleline(f);
                        r.request_focus();
                        if r.changed() || ui.button("Search").clicked() {
                            go = true;
                        }
                        if ui.input(|i| i.key_pressed(Key::Escape)) || ui.button("✖").clicked() {
                            close = true;
                        }
                        if let Some(h) = self.find_hits {
                            ui.label(RichText::new(format!("{h} matching lines")).color(theme::TEXT_DIM));
                        }
                    });
                    if go {
                        let needle = f.clone();
                        self.find_hits = self.tabs.get(self.active).and_then(|t| t.term()).map(|t| t.term.find(&needle));
                    }
                    if close {
                        self.find = None;
                        self.find_hits = None;
                        self.focus_active = true;
                    }
                }
            });

            // Start right at the header: egui's item spacing would leave a strip where
            // nothing is painted and the desktop shows through the transparent window.
            let mut area = ui.available_rect_before_wrap();
            area.min.y = header.response.rect.bottom();
            let visible: Vec<usize> = match self.split {
                Split::Single => vec![self.active],
                _ => {
                    let n = if self.split == Split::Grid { 4 } else { 2 };
                    let terms: Vec<usize> = (0..self.tabs.len()).filter(|i| self.tabs[*i].term().is_some()).collect();
                    let start = terms.iter().position(|i| *i == self.active).unwrap_or(0);
                    let mut v: Vec<usize> = terms.iter().cycle().skip(start).take(n.min(terms.len())).copied().collect();
                    if v.is_empty() {
                        v.push(self.active);
                    }
                    v
                }
            };
            let rects: Vec<egui::Rect> = match (self.split, visible.len()) {
                (_, 1) | (Split::Single, _) => vec![area],
                (Split::Vertical, _) | (Split::Grid, 2) => {
                    let w = area.width() / 2.0;
                    (0..2).map(|i| egui::Rect::from_min_size(area.min + Vec2::new(w * i as f32, 0.0), Vec2::new(w, area.height()))).collect()
                }
                (Split::Horizontal, _) => {
                    let h = area.height() / 2.0;
                    (0..2).map(|i| egui::Rect::from_min_size(area.min + Vec2::new(0.0, h * i as f32), Vec2::new(area.width(), h))).collect()
                }
                (Split::Grid, _) => {
                    let (w, h) = (area.width() / 2.0, area.height() / 2.0);
                    (0..4).map(|i| egui::Rect::from_min_size(area.min + Vec2::new(w * (i % 2) as f32, h * (i / 2) as f32), Vec2::new(w, h))).collect()
                }
            };

            let mut outputs: Vec<(usize, TermOutput)> = vec![];
            let settings = self.effective_settings(ctx.zoom_factor());
            let palettes: HashMap<usize, theme::Palette> =
                visible.iter().filter_map(|&i| self.tabs.get(i).and_then(|t| t.term()).map(|t| (i, self.palette_for(&t.session)))).collect();
            let multi = self.multiexec;
            let focus = std::mem::take(&mut self.focus_active);
            for (slot, &idx) in visible.iter().enumerate() {
                let Some(rect) = rects.get(slot).copied() else { break };
                let rect = if rects.len() > 1 { rect.shrink(1.0) } else { rect };
                let is_active = idx == self.active;
                ui.scope_builder(egui::UiBuilder::new().max_rect(rect), |ui| {
                    if rects.len() > 1 {
                        ui.painter().rect_stroke(rect, 0.0, Stroke::new(1.0_f32, if is_active { theme::ACCENT } else { theme::BORDER }), egui::StrokeKind::Outside);
                    }
                    let Some(tab) = self.tabs.get_mut(idx) else { return };
                    match &mut tab.kind {
                        TabKind::Home => self_home_placeholder(ui),
                        TabKind::Editor(e) => {
                            egui::Frame::new().fill(theme::BG).inner_margin(Margin::same(6)).show(ui, |ui| e.ui(ui, settings.font_size));
                        }
                        TabKind::Term(t) => {
                            let palette = palettes.get(&idx).cloned().unwrap_or_else(|| settings.scheme.palette());
                            let fs = t.session.font_size.unwrap_or(settings.font_size);
                            let mut stats = None;
                            let mut hist = crate::charts::History::default();
                            if let Some(m) = &mut t.monitor {
                                if !t.term.exited {
                                    m.poll(ui.ctx());
                                }
                                stats = m.stats.clone();
                                hist = m.history.clone();
                            }
                            let full = ui.available_rect_before_wrap();
                            let term_rect = if stats.is_some() {
                                egui::Rect::from_min_max(full.min, egui::pos2(full.max.x, full.max.y - 24.0))
                            } else {
                                full
                            };
                            let out = ui
                                .scope_builder(egui::UiBuilder::new().max_rect(term_rect), |ui| {
                                    t.term.show(ui, &settings, &palette, fs, multi, focus && is_active)
                                })
                                .inner;
                            if let Some(s) = stats {
                                let bar = egui::Rect::from_min_max(egui::pos2(full.min.x, full.max.y - 24.0), full.max);
                                ui.scope_builder(egui::UiBuilder::new().max_rect(bar), |ui| {
                                    ui.painter().rect_filled(bar, 0.0, theme::PANEL);
                                    ui.add_space(3.0);
                                    ui.horizontal(|ui| {
                                        ui.add_space(4.0);
                                        monitor_bar(ui, &s, &hist);
                                    });
                                });
                            }
                            outputs.push((idx, out));
                        }
                    }
                });
            }
            if matches!(self.tabs.get(self.active).map(|t| &t.kind), Some(TabKind::Home)) && self.split == Split::Single {
                // Draw home over the placeholder.
                ui.scope_builder(egui::UiBuilder::new().max_rect(area), |ui| self.home(ui));
            }

            let mut to_close = vec![];
            let mut to_restart = vec![];
            let mut to_save = vec![];
            for (idx, out) in outputs {
                if out.clicked {
                    self.active = idx;
                }
                if !out.input.is_empty() {
                    if let Some(rec) = &mut self.recording {
                        if idx == self.active {
                            rec.push_str(&String::from_utf8_lossy(&out.input).replace('\r', "\n"));
                        }
                    }
                    if let Some(TabKind::Term(t)) = self.tabs.get_mut(idx).map(|t| &mut t.kind) {
                        t.auth.on_input(&out.input);
                    }
                    self.send_to_targets(&out.input, Some(idx));
                }
                if out.close {
                    to_close.push(self.tabs[idx].id);
                }
                if out.restart {
                    to_restart.push(idx);
                }
                if out.save {
                    to_save.push(idx);
                }
                if out.find {
                    self.active = idx;
                    self.find = Some(String::new());
                }
            }
            for idx in to_restart {
                self.restart_tab(ctx, idx);
            }
            for idx in to_save {
                self.save_output(idx);
            }
            for id in to_close {
                if let Some(i) = self.tabs.iter().position(|t| t.id == id) {
                    self.close_tab(i);
                }
            }
        });
    }

    // ------------------------------------------------------------ dialogs

    fn session_editor(&mut self, ctx: &egui::Context) {
        let creds = self.passwords.vault.credential_names();
        let proxy_saved = self.editor.as_ref().is_some_and(|ed| self.proxy_password_saved(&ed.session.proxy_host, ed.session.proxy_port, &ed.session.proxy_user));
        let mut new_cred = false;
        let mut manage_creds = false;
        let Some(ed) = &mut self.editor else { return };
        let mut open = true;
        let mut action: Option<bool> = None; // Some(true)=save+connect, Some(false)=cancel
        let mut save_only = false;
        egui::Window::new("Session settings")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(720.0)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                let s = &mut ed.session;
                let proxy_pw = &mut ed.proxy_password;
                // session type picker
                egui::Frame::new().fill(theme::BG).corner_radius(4).inner_margin(Margin::same(6)).show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 2.0;
                        for k in SessionType::ALL {
                            let sel = s.kind == k;
                            let r = ribbon_button(ui, k.icon(), k.label(), sel);
                            if r.clicked() && !sel {
                                s.kind = k;
                                s.port = k.default_port();
                            }
                        }
                    });
                });
                ui.add_space(6.0);
                ui.group(|ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(format!("Basic {} settings", s.kind.label())).strong().color(theme::ACCENT));
                    ui.horizontal(|ui| match s.kind {
                        SessionType::Shell => {
                            ui.label("Terminal shell");
                            ui.add(egui::TextEdit::singleline(&mut s.shell).hint_text("default ($SHELL)"));
                            ui.label("Startup directory");
                            ui.text_edit_singleline(&mut s.startup_dir);
                        }
                        SessionType::Serial => {
                            ui.label("Serial port *");
                            egui::ComboBox::from_id_salt("dev").selected_text(&s.serial_device).show_ui(ui, |ui| {
                                for d in serial_ports() {
                                    ui.selectable_value(&mut s.serial_device, d.clone(), d);
                                }
                            });
                            ui.text_edit_singleline(&mut s.serial_device);
                            ui.label("Speed (bps) *");
                            egui::ComboBox::from_id_salt("baud").selected_text(s.baud.to_string()).show_ui(ui, |ui| {
                                for b in [300, 1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600] {
                                    ui.selectable_value(&mut s.baud, b, b.to_string());
                                }
                            });
                        }
                        SessionType::File | SessionType::Browser => {
                            ui.label(if s.kind == SessionType::File { "File / folder *" } else { "URL *" });
                            ui.add(egui::TextEdit::singleline(&mut s.target).desired_width(420.0));
                            if s.kind == SessionType::File && ui.button("…").clicked() {
                                if let Some(p) = rfd::FileDialog::new().pick_file() {
                                    s.target = p.display().to_string();
                                }
                            }
                        }
                        _ => {
                            ui.label("Remote host *");
                            ui.add(egui::TextEdit::singleline(&mut s.host).desired_width(200.0));
                            ui.label("Username");
                            let hint = if !s.credential.is_empty() {
                                format!("from 🔑 {}", s.credential)
                            } else if matches!(s.kind, SessionType::Ssh | SessionType::Sftp | SessionType::Mosh) {
                                session::DEFAULT_SSH_USER.to_string()
                            } else {
                                String::new()
                            };
                            ui.add(egui::TextEdit::singleline(&mut s.username).desired_width(120.0).hint_text(hint));
                            let label = if s.credential.is_empty() { "🔑".to_string() } else { format!("🔑 {}", s.credential) };
                            ui.menu_button(label, |ui| {
                                ui.label(RichText::new("Use credentials").strong());
                                if ui.radio(s.credential.is_empty(), "None (type password at login)").clicked() {
                                    s.credential.clear();
                                    ui.close();
                                }
                                for c in &creds {
                                    if ui.radio(&s.credential == c, c).clicked() {
                                        s.credential = c.clone();
                                        ui.close();
                                    }
                                }
                                ui.separator();
                                if ui.button("➕ New credentials…").clicked() {
                                    new_cred = true;
                                    ui.close();
                                }
                                if ui.button("🔒 Manage credentials…").clicked() {
                                    manage_creds = true;
                                    ui.close();
                                }
                            })
                            .response
                            .on_hover_text("Create or manage credentials");
                            if s.kind == SessionType::Rdp {
                                ui.label("Domain");
                                ui.add(egui::TextEdit::singleline(&mut s.domain).hint_text("optional").desired_width(110.0));
                            }
                            ui.label("Port");
                            ui.add(egui::DragValue::new(&mut s.port).range(1..=65535));
                        }
                    });
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut ed.page, EditPage::Advanced, format!("🔧 Advanced {} settings", s.kind.label()));
                    if s.kind.is_terminal() {
                        ui.selectable_value(&mut ed.page, EditPage::Terminal, "🖵 Terminal settings");
                    }
                    ui.selectable_value(&mut ed.page, EditPage::Bookmark, "⭐ Bookmark settings");
                });
                egui::Frame::new().fill(theme::BG).corner_radius(4).inner_margin(Margin::same(10)).show(ui, |ui| {
                    ui.set_min_height(170.0);
                    ui.set_width(ui.available_width());
                    match ed.page {
                        EditPage::Advanced => advanced_page(ui, s, proxy_pw, proxy_saved),
                        EditPage::Terminal => {
                            egui::Grid::new("termset").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                                ui.label("Color scheme");
                                let cur = s.scheme.map(|x| x.palette().name).unwrap_or("Default (global)");
                                egui::ComboBox::from_id_salt("sch").selected_text(cur).show_ui(ui, |ui| {
                                    ui.selectable_value(&mut s.scheme, None, "Default (global)");
                                    for sc in Scheme::ALL {
                                        ui.selectable_value(&mut s.scheme, Some(sc), sc.palette().name);
                                    }
                                });
                                ui.end_row();
                                ui.label("Font size");
                                let mut custom = s.font_size.is_some();
                                ui.horizontal(|ui| {
                                    ui.checkbox(&mut custom, "Override");
                                    if custom {
                                        let mut v = s.font_size.unwrap_or(14.0);
                                        ui.add(egui::Slider::new(&mut v, 8.0..=32.0));
                                        s.font_size = Some(v);
                                    } else {
                                        s.font_size = None;
                                    }
                                });
                                ui.end_row();
                            });
                        }
                        EditPage::Bookmark => {
                            egui::Grid::new("bm").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                                ui.label("Session name");
                                let hint = s.display_name();
                                ui.add(egui::TextEdit::singleline(&mut s.name).hint_text(hint));
                                ui.end_row();
                                ui.label("Folder");
                                ui.add(egui::TextEdit::singleline(&mut s.folder).hint_text("(root)"));
                                ui.end_row();
                            });
                        }
                    }
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("   Cancel   ").clicked() {
                            action = Some(false);
                        }
                        if ui.button("   Save   ").clicked() {
                            save_only = true;
                        }
                        if ui.add(egui::Button::new(RichText::new("   OK   ").strong()).fill(theme::ACCENT_DIM)).clicked() {
                            action = Some(true);
                        }
                    });
                });
            });
        if new_cred {
            self.passwords.new_credential();
        }
        if manage_creds {
            self.passwords.open = true;
        }
        if !open {
            action = Some(false);
        }
        if action.is_none() && !save_only {
            return;
        }
        let ed = self.editor.take().unwrap();
        if action == Some(false) {
            return;
        }
        let mut s = ed.session;
        for f in [&mut s.host, &mut s.username, &mut s.domain] {
            *f = f.trim().to_string();
        }
        if s.kind.needs_host() && s.host.trim().is_empty() {
            self.notify("Remote host is required", true);
            self.editor = Some(SessionEditor { session: s, proxy_password: ed.proxy_password, is_new: ed.is_new, page: ed.page });
            return;
        }
        if s.proxy_kind != crate::config::ProxyKind::None && !s.proxy_user.trim().is_empty() && !ed.proxy_password.is_empty() {
            self.save_proxy_password(&s.proxy_host, s.proxy_port, &s.proxy_user, &ed.proxy_password);
        }
        if ed.is_new {
            s.id = self.cfg.alloc_id();
            self.cfg.sessions.push(s.clone());
        } else if let Some(x) = self.cfg.sessions.iter_mut().find(|x| x.id == s.id) {
            *x = s.clone();
        }
        self.cfg.save();
        if !save_only {
            self.open_session(ctx, s);
        }
    }

    fn proxy_password_saved(&self, host: &str, port: u16, user: &str) -> bool {
        !user.trim().is_empty()
            && self.passwords.vault.contains(
                crate::vault::EntryKind::Password,
                session::PROXY_PROTOCOL,
                &session::proxy_label(host, port),
                user.trim(),
            )
    }

    fn save_proxy_password(&mut self, host: &str, port: u16, user: &str, password: &str) {
        let label = session::proxy_label(host, port);
        let r = self.passwords.vault.put(crate::vault::EntryKind::Password, session::PROXY_PROTOCOL, &label, user.trim(), password);
        if let Err(e) = r {
            self.notify(format!("Proxy password not saved: {e}"), true);
        }
    }

    fn proxy_window(&mut self, ctx: &egui::Context) {
        use crate::config::ProxyKind;
        if !self.proxy_open {
            self.proxy_password.clear();
            return;
        }
        let p = &self.cfg.settings.proxy;
        let saved = if p.kind == ProxyKind::Xray {
            crate::xray::has_link(&self.passwords.vault)
        } else {
            self.proxy_password_saved(&p.host, p.port, &p.user)
        };
        let mut open = true;
        let mut save = false;
        egui::Window::new("🌐 Proxy for servers in Iran")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                let p = &mut self.cfg.settings.proxy;
                ui.checkbox(&mut p.enabled, "Use this proxy for servers in Iran");
                ui.add_space(4.0);
                egui::Grid::new("gproxy").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                    ui.label("Type");
                    egui::ComboBox::from_id_salt("gproxy_kind").selected_text(p.kind.label()).show_ui(ui, |ui| {
                        for k in [ProxyKind::Socks5, ProxyKind::Socks4, ProxyKind::Http, ProxyKind::Xray] {
                            ui.selectable_value(&mut p.kind, k, k.label());
                        }
                    });
                    ui.end_row();
                    if p.kind == ProxyKind::Xray {
                        ui.label("Link");
                        let hint = if saved { "saved — paste to replace" } else { "vless://…" };
                        ui.add(egui::TextEdit::singleline(&mut self.proxy_password).password(true).hint_text(hint).desired_width(300.0));
                        ui.end_row();
                        return;
                    }
                    ui.label("Server");
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut p.host).hint_text("127.0.0.1").desired_width(160.0));
                        ui.label("port");
                        ui.add(egui::DragValue::new(&mut p.port).range(1..=65535));
                    });
                    ui.end_row();
                    ui.label("Login");
                    proxy_login(ui, p.kind, &mut p.user, &mut self.proxy_password, saved);
                    ui.end_row();
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "Used by every SSH and SFTP session whose server address is in Iran (RIPE NCC data), \
                         instead of any proxy set on the session. Applies to new connections.",
                    )
                    .small()
                    .color(theme::TEXT_DIM),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        save = ui.add(egui::Button::new(RichText::new("   Save   ").strong()).fill(theme::ACCENT_DIM)).clicked();
                    });
                });
            });
        if save {
            let p = self.cfg.settings.proxy.clone();
            if p.kind == ProxyKind::Xray && !self.proxy_password.trim().is_empty() {
                if let Err(e) = crate::xray::save_link(&mut self.passwords.vault, &self.proxy_password) {
                    self.notify(format!("Link not saved: {e}"), true);
                    return;
                }
                // a running Xray still serves the old link; the next connection restarts it
                self.proxy_password.clear();
            } else if !self.proxy_password.is_empty() && !p.user.trim().is_empty() {
                let pw = std::mem::take(&mut self.proxy_password);
                self.save_proxy_password(&p.host, p.port, &p.user, &pw);
            }
            self.cfg.save();
            open = false;
        }
        if !open {
            self.proxy_open = false;
            self.proxy_password.clear();
        }
    }

    fn settings_window(&mut self, ctx: &egui::Context) {
        if !self.settings_open {
            return;
        }
        let mut open = true;
        let mut changed = false;
        egui::Window::new("⚙ Configuration").open(&mut open).default_width(520.0).collapsible(false).show(ctx, |ui| {
            let st = &mut self.cfg.settings;
            ui.label(RichText::new("Terminal").strong().color(theme::ACCENT));
            egui::Grid::new("set").num_columns(2).spacing([16.0, 8.0]).show(ui, |ui| {
                ui.label("Color scheme");
                egui::ComboBox::from_id_salt("scheme").selected_text(st.scheme.palette().name).show_ui(ui, |ui| {
                    for sc in Scheme::ALL {
                        changed |= ui.selectable_value(&mut st.scheme, sc, sc.palette().name).changed();
                    }
                });
                ui.end_row();
                ui.label("");
                palette_preview(ui, &st.scheme.palette());
                ui.end_row();
                ui.label("Font size");
                changed |= ui.add(egui::Slider::new(&mut st.font_size, 8.0..=32.0).step_by(0.5)).changed();
                ui.end_row();
                ui.label("Interface zoom");
                ui.horizontal(|ui| {
                    let mut pct = (st.ui_zoom * 100.0).round();
                    if ui.add(egui::Slider::new(&mut pct, 50.0..=250.0).step_by(10.0).suffix(" %")).changed() {
                        st.ui_zoom = pct / 100.0;
                        ctx.set_zoom_factor(st.ui_zoom);
                        changed = true;
                    }
                    if ui.button("Reset (120 %)").clicked() {
                        st.ui_zoom = 1.2;
                        ctx.set_zoom_factor(1.2);
                        changed = true;
                    }
                });
                ui.end_row();
                ui.label("Cursor");
                ui.horizontal(|ui| {
                    changed |= ui.radio_value(&mut st.cursor, CursorStyle::Block, "Block").changed();
                    changed |= ui.radio_value(&mut st.cursor, CursorStyle::Underline, "Underline").changed();
                    changed |= ui.radio_value(&mut st.cursor, CursorStyle::Beam, "Line").changed();
                    changed |= ui.checkbox(&mut st.cursor_blink, "Blinking").changed();
                });
                ui.end_row();
                ui.label("Scrollback lines");
                changed |= ui.add(egui::DragValue::new(&mut st.scrollback).range(100..=200000)).changed();
                ui.end_row();
                ui.label("Default shell");
                changed |= ui.text_edit_singleline(&mut st.default_shell).changed();
                ui.end_row();
            });
            ui.add_space(6.0);
            ui.label(RichText::new("Behaviour").strong().color(theme::ACCENT));
            changed |= ui.checkbox(&mut st.copy_on_select, "Copy on select").changed();
            changed |= ui.checkbox(&mut st.paste_on_right_click, "Paste using right-click (instead of context menu)").changed();
            changed |= ui.checkbox(&mut st.bold_as_bright, "Show bold text in bright colors").changed();
            changed |= ui.checkbox(&mut st.syntax_highlight, "Syntax highlighting (standard keywords OK/warning/error)").changed();
            changed |= ui.checkbox(&mut st.start_local_terminal, "Start a local terminal on startup").changed();
            changed |= ui.checkbox(&mut st.show_toolbar, "Show ribbon toolbar").changed();
            if ui.button("📂 Open configuration folder").clicked() {
                let _ = std::process::Command::new("xdg-open").arg(Config::dir()).spawn();
            }
            ui.add_space(6.0);
            ui.label(RichText::new("Alacritty").strong().color(theme::ACCENT));
            changed |= ui
                .checkbox(&mut st.use_alacritty, "Use my Alacritty config (colors, cursor, font, scrollback, key bindings, shell)")
                .changed();
            ui.add_enabled_ui(st.use_alacritty, |ui| {
                changed |= ui
                    .checkbox(&mut st.transparent_terminal, "Transparent terminal background (Alacritty window.opacity)")
                    .on_hover_text("Lets the desktop show through terminals, like Alacritty. Off = solid background.")
                    .changed();
            });
            match (crate::alacritty::find_path(), crate::alacritty::error()) {
                (_, Some(e)) => ui.colored_label(theme::RED, format!("⚠ {e}")),
                (Some(p), None) => ui.label(RichText::new(format!("✔ {} — reloaded automatically when it changes", p.display())).small().color(theme::GREEN)),
                (None, None) => ui.label(RichText::new("No Alacritty config found (~/.config/alacritty/alacritty.toml)").small().color(theme::TEXT_DIM)),
            };
            if st.use_alacritty && crate::alacritty::current().is_some() {
                ui.label(RichText::new("Terminal colors, cursor and font size above are overridden by the Alacritty config.").small().color(theme::TEXT_DIM));
            }
            ui.add_space(6.0);
            ui.label(RichText::new("Passwords & SSH keys").strong().color(theme::ACCENT));
            ui.horizontal(|ui| {
                if ui.button("🔒 RustXterm passwords management").clicked() {
                    self.passwords.open = true;
                }
                if ui.button("🗝 SSH keys & agent").clicked() {
                    self.keys.show();
                }
            });
        });
        if changed {
            self.cfg.save();
        }
        if !open {
            self.settings_open = false;
            self.cfg.save();
        }
    }

    fn macro_window(&mut self, ctx: &egui::Context) {
        let Some((idx, m)) = &mut self.macro_edit else { return };
        let mut done = None;
        egui::Window::new("Edit macro").collapsible(false).anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label("Name");
                ui.text_edit_singleline(&mut m.name);
            });
            ui.label("Text sent to the terminal (new lines = Enter):");
            ui.add(egui::TextEdit::multiline(&mut m.text).code_editor().desired_rows(8).desired_width(420.0));
            ui.horizontal(|ui| {
                if ui.button("Save").clicked() {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    done = Some(false);
                }
            });
        });
        if let Some(ok) = done {
            if ok {
                let m = m.clone();
                match idx {
                    Some(i) => self.cfg.macros[*i] = m,
                    None => self.cfg.macros.push(m),
                }
                self.cfg.save();
            }
            self.macro_edit = None;
        }
    }

    fn tunnels_window(&mut self, ctx: &egui::Context) {
        if !self.tunnels.open {
            return;
        }
        let mut open = true;
        let mut start = None;
        let mut stop = None;
        let mut del = None;
        egui::Window::new("⇄ SSH tunnels (port forwarding)").open(&mut open).default_width(700.0).show(ctx, |ui| {
            if ui.button("➕ New SSH tunnel").clicked() {
                self.tunnels.edit = Some((None, Tunnel { ssh_port: 22, local_port: 8080, remote_port: 80, remote_host: "localhost".into(), ..Default::default() }));
            }
            ui.separator();
            egui::Grid::new("tun").striped(true).num_columns(7).spacing([12.0, 6.0]).show(ui, |ui| {
                for h in ["", "Name", "Type", "Forward", "SSH server", "Auto", ""] {
                    ui.label(RichText::new(h).strong().color(theme::ACCENT));
                }
                ui.end_row();
                for (i, t) in self.cfg.tunnels.clone().iter().enumerate() {
                    let running = self.tunnel_running(i);
                    ui.label(RichText::new("●").color(if running { theme::GREEN } else { theme::TEXT_DIM }));
                    ui.label(&t.name);
                    ui.label(format!("{:?}", t.kind));
                    ui.monospace(match t.kind {
                        TunnelKind::Local => format!("localhost:{} → {}:{}", t.local_port, t.remote_host, t.remote_port),
                        TunnelKind::Remote => format!("remote:{} → {}:{}", t.remote_port, t.remote_host, t.local_port),
                        TunnelKind::Dynamic => format!("SOCKS localhost:{}", t.local_port),
                    });
                    ui.monospace(format!("{}@{}:{}", t.ssh_user, t.ssh_host, t.ssh_port));
                    ui.label(if t.autostart { "✔" } else { "" });
                    ui.horizontal(|ui| {
                        if running {
                            if ui.button("⏹").on_hover_text("Stop").clicked() {
                                stop = Some(i);
                            }
                        } else if ui.button("▶").on_hover_text("Start").clicked() {
                            start = Some(i);
                        }
                        if ui.button("✏").clicked() {
                            self.tunnels.edit = Some((Some(i), t.clone()));
                        }
                        if ui.button("🗑").clicked() {
                            del = Some(i);
                        }
                    });
                    ui.end_row();
                }
            });
            if self.cfg.tunnels.is_empty() {
                ui.label(RichText::new("No tunnels defined.").color(theme::TEXT_DIM));
            }
        });
        if let Some(i) = start {
            self.start_tunnel(ctx, i);
        }
        if let Some(i) = stop {
            self.stop_tunnel(i);
        }
        if let Some(i) = del {
            self.stop_tunnel(i);
            self.cfg.tunnels.remove(i);
            self.tunnels.running = self.tunnels.running.drain().map(|(k, v)| (if k > i { k - 1 } else { k }, v)).collect();
            self.cfg.save();
        }
        self.tunnels.open = open;

        let Some((idx, t)) = &mut self.tunnels.edit else { return };
        let mut done = None;
        egui::Window::new("Edit SSH tunnel").collapsible(false).anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.radio_value(&mut t.kind, TunnelKind::Local, "Local port forwarding");
                ui.radio_value(&mut t.kind, TunnelKind::Remote, "Remote port forwarding");
                ui.radio_value(&mut t.kind, TunnelKind::Dynamic, "Dynamic (SOCKS proxy)");
            });
            tunnel_diagram(ui, t);
            egui::Grid::new("te").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                ui.label("Name");
                ui.text_edit_singleline(&mut t.name);
                ui.end_row();
                ui.label(if t.kind == TunnelKind::Remote { "Forwarded port (on SSH server)" } else { "Local port" });
                if t.kind == TunnelKind::Remote {
                    ui.add(egui::DragValue::new(&mut t.remote_port).range(1..=65535));
                } else {
                    ui.add(egui::DragValue::new(&mut t.local_port).range(1..=65535));
                }
                ui.end_row();
                if t.kind != TunnelKind::Dynamic {
                    ui.label(if t.kind == TunnelKind::Remote { "Destination host (local side)" } else { "Remote server" });
                    ui.text_edit_singleline(&mut t.remote_host);
                    ui.end_row();
                    ui.label(if t.kind == TunnelKind::Remote { "Destination port" } else { "Remote port" });
                    if t.kind == TunnelKind::Remote {
                        ui.add(egui::DragValue::new(&mut t.local_port).range(1..=65535));
                    } else {
                        ui.add(egui::DragValue::new(&mut t.remote_port).range(1..=65535));
                    }
                    ui.end_row();
                }
                ui.label("SSH server");
                ui.text_edit_singleline(&mut t.ssh_host);
                ui.end_row();
                ui.label("SSH login");
                ui.text_edit_singleline(&mut t.ssh_user);
                ui.end_row();
                ui.label("SSH port");
                ui.add(egui::DragValue::new(&mut t.ssh_port).range(1..=65535));
                ui.end_row();
                ui.label("Private key");
                ui.horizontal(|ui| {
                    ui.text_edit_singleline(&mut t.private_key);
                    if ui.button("…").clicked() {
                        if let Some(p) = rfd::FileDialog::new().set_directory(dirs::home_dir().unwrap_or_default().join(".ssh")).pick_file() {
                            t.private_key = p.display().to_string();
                        }
                    }
                });
                ui.end_row();
                ui.label("");
                ui.checkbox(&mut t.autostart, "Start at RustXterm startup");
                ui.end_row();
            });
            ui.horizontal(|ui| {
                if ui.button("Save").clicked() {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    done = Some(false);
                }
            });
        });
        if let Some(ok) = done {
            if ok && !t.ssh_host.trim().is_empty() {
                let t = t.clone();
                match idx {
                    Some(i) => self.cfg.tunnels[*i] = t,
                    None => self.cfg.tunnels.push(t),
                }
                self.cfg.save();
            }
            self.tunnels.edit = None;
        }
    }

    fn misc_windows(&mut self, ctx: &egui::Context) {
        if self.about_open {
            egui::Window::new("About").open(&mut self.about_open).collapsible(false).resizable(false).anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new("⌨").size(48.0).color(theme::ACCENT));
                    ui.label(RichText::new(APP_NAME).size(24.0).strong());
                    ui.label(format!("version {}", env!("CARGO_PKG_VERSION")));
                    ui.add_space(6.0);
                    ui.label("A dark-themed MobaXterm-style terminal written in Rust.");
                    ui.label(RichText::new("egui · alacritty_terminal · OpenSSH").color(theme::TEXT_DIM));
                });
                ui.separator();
                ui.label(RichText::new("Keyboard shortcuts").strong());
                egui::Grid::new("shortcuts").num_columns(2).spacing([16.0, 2.0]).show(ui, |ui| {
                    for (k, d) in [
                        ("Ctrl+Shift+T", "new local terminal"),
                        ("Ctrl+Shift+N", "new session"),
                        ("Ctrl+Shift+W", "close tab"),
                        ("Ctrl+Tab", "next tab"),
                        ("Ctrl+Shift+F", "find in terminal"),
                        ("Ctrl+Shift+M", "toggle MultiExec"),
                        ("Ctrl+Shift+C / V", "copy / paste"),
                        ("Shift+PgUp / PgDn", "scrollback"),
                        ("Esc", "close the topmost pop-up"),
                        ("F11", "fullscreen"),
                    ] {
                        ui.monospace(k);
                        ui.label(RichText::new(d).color(theme::TEXT_DIM));
                        ui.end_row();
                    }
                });
            });
        }
        if let Some((i, name)) = &mut self.rename {
            let mut done = None;
            egui::Window::new("Rename tab").collapsible(false).anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
                let r = ui.text_edit_singleline(name);
                r.request_focus();
                if ui.button("OK").clicked() || ui.input(|x| x.key_pressed(Key::Enter)) {
                    done = Some(true);
                }
                if ui.input(|x| x.key_pressed(Key::Escape)) {
                    done = Some(false);
                }
            });
            if let Some(ok) = done {
                if ok {
                    if let Some(t) = self.tabs.get_mut(*i) {
                        t.name = Some(name.clone()).filter(|n| !n.is_empty());
                    }
                }
                self.rename = None;
            }
        }
        if let Some((msg, at, err)) = &self.toast {
            if at.elapsed().as_secs_f32() > 5.0 {
                self.toast = None;
            } else {
                egui::Area::new("toast".into()).anchor(egui::Align2::RIGHT_BOTTOM, Vec2::new(-16.0, -32.0)).show(ctx, |ui| {
                    egui::Frame::new()
                        .fill(if *err { Color32::from_rgb(0x24, 0x0e, 0x10) } else { theme::PANEL_LIGHT })
                        .stroke(Stroke::new(1.0_f32, if *err { theme::RED } else { theme::ACCENT }))
                        .corner_radius(6)
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_max_width(380.0);
                            ui.label(msg.as_str());
                        });
                });
                ctx.request_repaint_after(std::time::Duration::from_millis(250));
            }
        }
        self.scanner.window(ctx);
        self.ports.window(ctx);
        self.http.window(ctx);
    }
}

impl eframe::App for App {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [0.0, 0.0, 0.0, 0.0]
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.sync_alacritty(ctx);
        self.shortcuts(ctx);
        // Remember zoom changes made with Ctrl+= / Ctrl+- / Ctrl+0.
        let zoom = ctx.zoom_factor();
        if (zoom - self.cfg.settings.ui_zoom).abs() > 0.001 {
            self.cfg.settings.ui_zoom = zoom;
            self.cfg.save();
        }
        // Give keyboard focus back to the active terminal whenever no other widget holds it
        // (e.g. after the window regains focus or a dialog closes).
        let window_focused = ctx.input(|i| i.focused || i.events.iter().any(|e| matches!(e, egui::Event::WindowFocused(true))));
        if window_focused && !self.dialog_open() && ctx.memory(|m| m.focused().is_none()) {
            self.focus_active = true;
        }
        if self.cfg.settings.show_toolbar {
            self.ribbon(ctx);
        }
        self.handle_file_drops(ctx);
        self.file_drag_hint(ctx);
        self.sidebar(ctx);
        self.central(ctx);
        self.session_editor(ctx);
        self.settings_window(ctx);
        self.proxy_window(ctx);
        self.macro_window(ctx);
        self.tunnels_window(ctx);
        self.misc_windows(ctx);
        self.mobarust_dialog(ctx);
        self.mobaconf_dialog(ctx);
        self.auth_tick();
        if self.passwords.ui(ctx, &mut self.cfg.settings) {
            self.cfg.save();
        }
        if let Some((msg, err)) = self.passwords.take_status() {
            self.notify(msg, err);
        }
        let ssh_sessions: Vec<(String, String, String, u16)> = self
            .cfg
            .sessions
            .iter()
            .filter(|s| s.kind == SessionType::Ssh)
            .map(|s| (s.display_name(), s.username.clone(), s.host.clone(), s.port))
            .collect();
        for a in self.keys.ui(ctx, &mut self.passwords.vault, &ssh_sessions) {
            match a {
                KeyAction::Toast(m, e) => self.notify(m, e),
                KeyAction::Terminal { title, program, args, host, port, user } => self.open_custom_terminal(ctx, title, &program, &args, host, port, user),
            }
        }
        // Window title follows the active tab.
        let title = match self.tabs.get(self.active) {
            Some(t) if !matches!(t.kind, TabKind::Home) => format!("{} — {APP_NAME}", t.title()),
            _ => APP_NAME.to_string(),
        };
        ctx.send_viewport_cmd(egui::ViewportCommand::Title(title));
    }

    fn raw_input_hook(&mut self, _ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        self.dnd.fix_input(raw_input);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if !self.extra_window {
            self.cfg.save();
        }
        crate::keys::stop_own_agent();
        crate::xray::stop();
        for t in &self.tabs {
            if let Some(tt) = t.term() {
                tt.term.shutdown();
            }
        }
    }
}

/// Highlights a folder header under a dragged session; returns the session released on it.
fn dropped_on_header(ui: &egui::Ui, r: &egui::Response) -> Option<Vec<u64>> {
    if r.dnd_hover_payload::<SessionDrag>().is_some() {
        ui.painter().rect_stroke(r.rect, 3.0, egui::Stroke::new(1.0_f32, theme::ACCENT), egui::StrokeKind::Inside);
    }
    r.dnd_release_payload::<SessionDrag>().map(|d| d.ids.clone())
}

fn self_home_placeholder(ui: &mut egui::Ui) {
    ui.painter().rect_filled(ui.max_rect(), 0.0, theme::BG);
    ui.centered_and_justified(|ui| ui.label(RichText::new("🏠 Home").color(theme::TEXT_DIM)));
}

fn advanced_page(ui: &mut egui::Ui, s: &mut Session, proxy_pw: &mut String, proxy_saved: bool) {
    match s.kind {
        SessionType::Ssh => {
            egui::Grid::new("adv").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                ui.label("");
                ui.horizontal(|ui| {
                    ui.checkbox(&mut s.x11, "X11-Forwarding");
                    ui.checkbox(&mut s.compression, "Compression");
                    ui.checkbox(&mut s.agent_forward, "Forward SSH agent");
                    ui.checkbox(&mut s.sftp_browser, "SSH-browser (SFTP)");
                    ui.checkbox(&mut s.remote_monitoring, "Remote monitoring");
                });
                ui.end_row();
                ui.label("Execute command");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut s.command).desired_width(300.0));
                    ui.checkbox(&mut s.keep_open, "Do not exit after command ends");
                });
                ui.end_row();
                ui.label("Use private key");
                key_picker(ui, &mut s.private_key);
                ui.end_row();
                ui.label("Jump host (-J)");
                ui.add(egui::TextEdit::singleline(&mut s.jump_host).hint_text("user@gateway:22"));
                ui.end_row();
                ui.label("Proxy");
                proxy_row(ui, s, proxy_pw, proxy_saved);
                ui.end_row();
                ui.label("Expert SSH options");
                ui.add(egui::TextEdit::singleline(&mut s.extra_args).hint_text("-o StrictHostKeyChecking=no").desired_width(300.0));
                ui.end_row();
            });
        }
        SessionType::Telnet | SessionType::Rsh | SessionType::Mosh => {
            ui.horizontal(|ui| {
                ui.label("Extra options");
                ui.text_edit_singleline(&mut s.extra_args);
            });
        }
        SessionType::Sftp => {
            ui.horizontal(|ui| {
                ui.label("Use private key");
                key_picker(ui, &mut s.private_key);
            });
            ui.horizontal(|ui| {
                ui.label("Proxy");
                proxy_row(ui, s, proxy_pw, proxy_saved);
            });
        }
        SessionType::Ftp => {
            ui.checkbox(&mut s.passive, "Passive mode");
        }
        SessionType::Rdp => {
            egui::Grid::new("rdp").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                ui.label("Resolution");
                egui::ComboBox::from_id_salt("res").selected_text(&s.resolution).show_ui(ui, |ui| {
                    for r in ["Fit to terminal", "1024x768", "1280x720", "1280x1024", "1600x900", "1920x1080", "2560x1440"] {
                        ui.selectable_value(&mut s.resolution, r.to_string(), r);
                    }
                });
                ui.end_row();
                ui.label("");
                ui.checkbox(&mut s.fullscreen, "Fullscreen");
                ui.end_row();
                ui.label("");
                ui.checkbox(&mut s.rdp_kerberos, "Allow Kerberos authentication (domain-joined servers)");
                ui.end_row();
                ui.label("Extra xfreerdp options");
                ui.text_edit_singleline(&mut s.extra_args);
                ui.end_row();
            });
            client_hint(ui, SessionType::Rdp, "the RDP window opens separately; password and certificate prompts appear in the tab");
        }
        SessionType::Vnc => {
            ui.checkbox(&mut s.view_only, "View only (disable mouse and keyboard inputs)");
            ui.checkbox(&mut s.fullscreen, "Fullscreen");
            client_hint(ui, SessionType::Vnc, "external window");
        }
        SessionType::Serial => {
            egui::Grid::new("ser").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                ui.label("Data bits");
                egui::ComboBox::from_id_salt("db").selected_text(s.data_bits.to_string()).show_ui(ui, |ui| {
                    for b in [5u8, 6, 7, 8] {
                        ui.selectable_value(&mut s.data_bits, b, b.to_string());
                    }
                });
                ui.end_row();
                ui.label("Stop bits");
                egui::ComboBox::from_id_salt("sb").selected_text(s.stop_bits.to_string()).show_ui(ui, |ui| {
                    for b in [1u8, 2] {
                        ui.selectable_value(&mut s.stop_bits, b, b.to_string());
                    }
                });
                ui.end_row();
                ui.label("Parity");
                egui::ComboBox::from_id_salt("par").selected_text(&s.parity).show_ui(ui, |ui| {
                    for p in ["None", "Odd", "Even"] {
                        ui.selectable_value(&mut s.parity, p.to_string(), p);
                    }
                });
                ui.end_row();
                ui.label("Flow control");
                egui::ComboBox::from_id_salt("flow").selected_text(&s.flow).show_ui(ui, |ui| {
                    for p in ["None", "Xon/Xoff", "Rts/Cts"] {
                        ui.selectable_value(&mut s.flow, p.to_string(), p);
                    }
                });
                ui.end_row();
            });
            client_hint(ui, SessionType::Serial, "runs in a terminal tab");
        }
        SessionType::Shell => {
            ui.label("Execute the following commands at startup:");
            ui.add(egui::TextEdit::multiline(&mut s.command).code_editor().desired_rows(4).desired_width(f32::INFINITY));
        }
        SessionType::Xdmcp => {
            ui.label(RichText::new("Starts Xephyr -query <host> on display :5.").color(theme::TEXT_DIM));
        }
        SessionType::File | SessionType::Browser => {
            ui.label(RichText::new("Opens the target with the default application (xdg-open).").color(theme::TEXT_DIM));
        }
    }
}

fn proxy_row(ui: &mut egui::Ui, s: &mut Session, password: &mut String, saved: bool) {
    use crate::config::ProxyKind;
    ui.vertical(|ui| {
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("proxy").selected_text(s.proxy_kind.label()).show_ui(ui, |ui| {
                for k in ProxyKind::ALL {
                    ui.selectable_value(&mut s.proxy_kind, k, k.label());
                }
            });
            if s.proxy_kind != ProxyKind::None {
                ui.add(egui::TextEdit::singleline(&mut s.proxy_host).hint_text("127.0.0.1").desired_width(140.0));
                ui.label("port");
                ui.add(egui::DragValue::new(&mut s.proxy_port).range(1..=65535));
            }
        });
        if s.proxy_kind != ProxyKind::None {
            proxy_login(ui, s.proxy_kind, &mut s.proxy_user, password, saved);
        }
    });
}

/// User / password fields of a proxy (SOCKS4 has a user id only).
fn proxy_login(ui: &mut egui::Ui, kind: crate::config::ProxyKind, user: &mut String, password: &mut String, saved: bool) {
    ui.horizontal(|ui| {
        ui.label("user");
        ui.add(egui::TextEdit::singleline(user).hint_text("none").desired_width(110.0));
        if kind != crate::config::ProxyKind::Socks4 && !user.trim().is_empty() {
            ui.label("password");
            let hint = if saved { "saved" } else { "" };
            ui.add(egui::TextEdit::singleline(password).password(true).hint_text(hint).desired_width(150.0));
        }
    });
}

fn key_picker(ui: &mut egui::Ui, key: &mut String) {
    ui.horizontal(|ui| {
        ui.add(egui::TextEdit::singleline(key).hint_text("~/.ssh/id_ed25519").desired_width(260.0));
        if ui.button("📂").clicked() {
            if let Some(p) = rfd::FileDialog::new().set_directory(dirs::home_dir().unwrap_or_default().join(".ssh")).pick_file() {
                *key = p.display().to_string();
            }
        }
    });
}

fn tunnel_diagram(ui: &mut egui::Ui, t: &Tunnel) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width().max(560.0), 70.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, 4.0, theme::BG);
    let boxes = match t.kind {
        TunnelKind::Local => ["Local clients", "My computer", "SSH server", "Remote server"],
        TunnelKind::Remote => ["Local server", "My computer", "SSH server", "Remote clients"],
        TunnelKind::Dynamic => ["Local apps (SOCKS)", "My computer", "SSH server", "Internet"],
    };
    let w = rect.width() / 4.0;
    for (i, b) in boxes.iter().enumerate() {
        let r = egui::Rect::from_center_size(egui::pos2(rect.left() + w * (i as f32 + 0.5), rect.center().y), Vec2::new(w - 30.0, 36.0));
        p.rect(r, 4.0, theme::PANEL_LIGHT, Stroke::new(1.0_f32, if i == 1 || i == 2 { theme::ACCENT } else { theme::BORDER }), egui::StrokeKind::Inside);
        p.text(r.center(), egui::Align2::CENTER_CENTER, b, FontId::proportional(12.0), theme::TEXT);
        if i < 3 {
            let a = egui::pos2(r.right() + 2.0, r.center().y);
            let color = if i == 1 { theme::GREEN } else { theme::TEXT_DIM };
            p.arrow(a, Vec2::new(24.0, 0.0), Stroke::new(if i == 1 { 3.0_f32 } else { 1.5 }, color));
        }
    }
}

fn palette_preview(ui: &mut egui::Ui, p: &crate::theme::Palette) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(300.0, 40.0), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, 4.0, p.bg);
    let sw = (rect.width() - 16.0) / 8.0;
    for i in 0..16 {
        let r = egui::Rect::from_min_size(egui::pos2(rect.left() + 8.0 + sw * (i % 8) as f32, rect.top() + 6.0 + 14.0 * (i / 8) as f32), Vec2::new(sw - 3.0, 11.0));
        painter.rect_filled(r, 2.0, p.ansi[i]);
    }
}

fn ribbon_button(ui: &mut egui::Ui, icon: &str, label: &str, active: bool) -> egui::Response {
    let size = Vec2::new(62.0, 50.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let p = ui.painter();
    if active {
        p.rect_filled(rect, 4.0, theme::ACCENT_DIM.gamma_multiply(0.6));
        p.rect_stroke(rect, 4.0, Stroke::new(1.0_f32, theme::ACCENT), egui::StrokeKind::Inside);
    } else if resp.hovered() {
        p.rect_filled(rect, 4.0, theme::PANEL_LIGHT);
    }
    let icon_color = if active || resp.hovered() { theme::ACCENT } else { Color32::from_rgb(0xa9, 0xad, 0xb7) };
    p.text(rect.center_top() + Vec2::new(0.0, 17.0), egui::Align2::CENTER_CENTER, icon, FontId::proportional(22.0), icon_color);
    p.text(rect.center_bottom() - Vec2::new(0.0, 9.0), egui::Align2::CENTER_CENTER, label, FontId::proportional(11.0), theme::TEXT);
    resp
}

fn big_button(ui: &mut egui::Ui, icon: &str, label: &str) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(212.0, 84.0), Sense::click());
    let p = ui.painter();
    let fill = if resp.hovered() { theme::PANEL_LIGHT } else { theme::PANEL };
    p.rect(rect, 8.0, fill, Stroke::new(1.0_f32, if resp.hovered() { theme::ACCENT } else { theme::BORDER }), egui::StrokeKind::Inside);
    p.text(rect.center() - Vec2::new(0.0, 12.0), egui::Align2::CENTER_CENTER, icon, FontId::proportional(28.0), theme::ACCENT);
    p.text(rect.center() + Vec2::new(0.0, 22.0), egui::Align2::CENTER_CENTER, label, FontId::proportional(14.0), theme::TEXT);
    resp
}

fn client_hint(ui: &mut egui::Ui, kind: SessionType, note: &str) {
    match session::clients(kind).iter().find(|c| session::which(c).is_some()) {
        Some(c) => ui.label(RichText::new(format!("✔ Using {c} ({note}).")).color(theme::GREEN)),
        None => ui.label(
            RichText::new(format!("⚠ No client found — install one of: {}", session::clients(kind).join(", "))).color(theme::ORANGE),
        ),
    };
}

fn missing_client(program: &str, kind: SessionType) -> String {
    let alts = session::clients(kind);
    if alts.len() > 1 {
        format!("No {} client found in PATH (tried: {}). Install one of them to use {} sessions.", kind.label(), alts.join(", "), kind.label())
    } else {
        format!("'{program}' was not found in PATH — install it to use {} sessions", kind.label())
    }
}

fn shellexpand(s: &str) -> String {
    if let Some(rest) = s.strip_prefix('~') {
        if let Some(h) = dirs::home_dir() {
            return format!("{}{rest}", h.display());
        }
    }
    s.to_string()
}

fn serial_ports() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir("/dev")
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with("ttyUSB") || n.starts_with("ttyACM") || n.starts_with("ttyS") && n.len() <= 5)
                .map(|n| format!("/dev/{n}"))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}
