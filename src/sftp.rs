//! SFTP side-browser and remote monitoring bar for SSH tabs.
//! Everything reuses the tab's OpenSSH ControlMaster socket, so no second login is needed.

use crate::session::SshTarget;
use crate::theme;
use egui::{Color32, RichText};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub is_link: bool,
    pub size: u64,
    pub perms: String,
    pub owner: String,
    pub mtime: String,
}

enum Msg {
    Listing(Result<(String, Vec<Entry>), String>),
    Done(Result<String, String>),
    /// Result of a drag to another application, which is not a tracked operation.
    Note(String),
    /// Transfer id, its label, and scp's latest meter reading once there is one.
    Progress(u64, String, Option<Progress>),
    TransferEnd(u64),
}

struct Transfer {
    id: u64,
    label: String,
    progress: Option<Progress>,
}

/// The rows being dragged inside the file list.
struct RowDrag(Vec<String>);

pub fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The script goes to `sh` on stdin: the login shell may be fish, or wrap `ls` in something
/// colourful, and stdin needs no quoting that every shell agrees on.
fn ssh_run(t: &SshTarget, script: &str) -> Result<String, String> {
    let mut child = Command::new("ssh")
        .args(t.base_args())
        .arg("-o")
        .arg("ConnectTimeout=5")
        .arg(&t.destination)
        .arg("--")
        .arg("sh -s")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("ssh: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(script.as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| format!("ssh: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// One line of scp's progress meter.
#[derive(Clone, Debug, PartialEq)]
struct Progress {
    file: String,
    percent: u32,
    rate: String,
    eta: String,
}

/// `name   45%  120MB  12.3MB/s   00:12 ETA`; the name may hold spaces, or a `%` of its own.
fn parse_progress(line: &str) -> Option<Progress> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    let i = toks.iter().rposition(|t| t.strip_suffix('%').is_some_and(|p| p.parse::<u32>().is_ok()))?;
    let rate = toks.get(i + 2).filter(|r| r.ends_with("/s"))?;
    Some(Progress {
        file: toks[..i].join(" "),
        percent: toks[i].trim_end_matches('%').parse().ok()?,
        rate: rate.to_string(),
        eta: toks.get(i + 3).filter(|e| e.contains(':')).map_or_else(String::new, |e| e.to_string()),
    })
}

fn scp_command(t: &SshTarget, from: &str, to: &str, recursive: bool) -> Command {
    let mut c = Command::new("scp");
    c.arg("-o")
        .arg(format!("ControlPath={}", t.control_path.display()))
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-P")
        .arg(t.port.to_string());
    if recursive {
        c.arg("-r");
    }
    c.arg(from).arg(to);
    c
}

/// A pseudo-terminal for scp to own: it only draws its meter on its controlling terminal.
fn open_pty() -> Option<(File, OwnedFd)> {
    let (mut master, mut slave) = (-1, -1);
    // wide enough that long names don't squeeze the numbers off the line
    let size = libc::winsize { ws_row: 24, ws_col: 400, ws_xpixel: 0, ws_ypixel: 0 };
    // Safety: the out-pointers are valid and each descriptor is owned exactly once below.
    if unsafe { libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), &size) } != 0 {
        return None;
    }
    unsafe { Some((File::from(OwnedFd::from_raw_fd(master)), OwnedFd::from_raw_fd(slave))) }
}

/// Runs scp, reporting its meter to the browser as a transfer row.
fn scp(t: &SshTarget, label: &str, from: &str, to: &str, recursive: bool, tx: &Sender<Msg>, ctx: &egui::Context) -> Result<String, String> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let report = |p| {
        let _ = tx.send(Msg::Progress(id, label.to_string(), p));
        ctx.request_repaint();
    };
    report(None);
    let (mut master, slave) = open_pty().ok_or("scp: no pseudo-terminal available")?;
    let mut c = scp_command(t, from, to, recursive);
    c.stdin(Stdio::null()).stdout(Stdio::from(slave)).stderr(Stdio::piped());
    // Safety: only async-signal-safe calls, on the child's own stdout (the pty).
    unsafe {
        c.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(1, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let result = c.spawn().map_err(|e| format!("scp: {e}")).and_then(|child| {
        drop(c); // closes our copy of the pty, so reading ends with scp
        let (mut buf, mut line) = ([0u8; 4096], Vec::new());
        while let Ok(n @ 1..) = master.read(&mut buf) {
            for &b in &buf[..n] {
                if b == b'\r' || b == b'\n' {
                    if let Some(p) = parse_progress(&String::from_utf8_lossy(&line)) {
                        report(Some(p));
                    }
                    line.clear();
                } else {
                    line.push(b);
                }
            }
        }
        child.wait_with_output().map_err(|e| format!("scp: {e}"))
    });
    let _ = tx.send(Msg::TransferEnd(id));
    ctx.request_repaint();
    let out = result?;
    if out.status.success() {
        Ok(format!("Transferred {label}"))
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn parse_ls(out: &str) -> (String, Vec<Entry>) {
    let mut lines = out.lines();
    let cwd = lines.next().unwrap_or("/").trim().to_string();
    let mut v = vec![];
    for l in lines {
        let tok: Vec<&str> = l.split_whitespace().collect();
        if tok.len() < 7 || l.starts_with("total") {
            continue;
        }
        let perms = tok[0];
        // perms links owner group size DATE name
        let (mtime, name_idx) = if tok[5].len() == 16 && tok[5].as_bytes()[4] == b'-' {
            (tok[5].replace('_', " "), 6)
        } else if tok.len() >= 9 {
            (format!("{} {} {}", tok[5], tok[6], tok[7]), 8)
        } else {
            continue;
        };
        // keep original spacing of the file name
        let mut name = tok[name_idx..].join(" ");
        if let Some(pos) = find_nth_field(l, name_idx) {
            name = l[pos..].to_string();
        }
        let is_link = perms.starts_with('l');
        if is_link {
            if let Some((n, _)) = name.split_once(" -> ") {
                name = n.to_string();
            }
        }
        if name == "." {
            continue;
        }
        v.push(Entry {
            is_dir: perms.starts_with('d') || (is_link && l.ends_with('/')),
            is_link,
            size: tok[4].parse().unwrap_or(0),
            perms: perms.to_string(),
            owner: tok[2].to_string(),
            mtime,
            name,
        });
    }
    v.sort_by(|a, b| (b.name == "..").cmp(&(a.name == "..")).then(b.is_dir.cmp(&a.is_dir)).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    (cwd, v)
}

fn find_nth_field(l: &str, n: usize) -> Option<usize> {
    let mut count = 0;
    let mut in_field = false;
    for (i, c) in l.char_indices() {
        if c.is_whitespace() {
            in_field = false;
        } else if !in_field {
            if count == n {
                return Some(i);
            }
            count += 1;
            in_field = true;
        }
    }
    None
}

pub fn human(n: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut f = n as f64;
    let mut i = 0;
    while f >= 1024.0 && i < 4 {
        f /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{f:.1} {}", U[i])
    }
}

pub struct SftpBrowser {
    pub target: SshTarget,
    pub cwd: String,
    path_edit: String,
    entries: Vec<Entry>,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    busy: usize,
    connected: bool,
    pub status: String,
    last_try: Option<Instant>,
    selected: BTreeSet<String>,
    /// Row a Shift+click range starts from.
    anchor: Option<String>,
    filter: String,
    rename: Option<(String, String)>,
    new_dir: Option<String>,
    confirm_delete: Option<Vec<String>>,
    pub follow_cd: Option<String>,
    transfers: Vec<Transfer>,
    /// Folder rows of the last frame, to resolve where outside drags are pointing.
    dir_rows: Vec<(egui::Rect, String)>,
    /// Position of a file drag from another application.
    pub drop_hover: Option<egui::Pos2>,
}

impl SftpBrowser {
    pub fn new(target: SshTarget) -> Self {
        let (tx, rx) = channel();
        Self {
            target,
            cwd: "~".into(),
            path_edit: String::new(),
            entries: vec![],
            tx,
            rx,
            busy: 0,
            connected: false,
            status: "Waiting for SSH authentication…".into(),
            last_try: None,
            selected: BTreeSet::new(),
            anchor: None,
            filter: String::new(),
            rename: None,
            new_dir: None,
            confirm_delete: None,
            follow_cd: None,
            transfers: vec![],
            dir_rows: vec![],
            drop_hover: None,
        }
    }

    fn spawn(&mut self, ctx: &egui::Context, f: impl FnOnce(SshTarget) -> Msg + Send + 'static) {
        let tx = self.tx.clone();
        let t = self.target.clone();
        let ctx = ctx.clone();
        self.busy += 1;
        std::thread::spawn(move || {
            let _ = tx.send(f(t));
            ctx.request_repaint();
        });
    }

    pub fn list(&mut self, ctx: &egui::Context, dir: &str) {
        let target = if dir == "~" { "~".to_string() } else { quote(dir) };
        let script = format!(
            "cd {target} 2>/dev/null || cd ~; pwd; LC_ALL=C ls -la --time-style=+%Y-%m-%d_%H:%M . 2>/dev/null || LC_ALL=C ls -la ."
        );
        self.spawn(ctx, move |t| Msg::Listing(ssh_run(&t, &script).map(|o| parse_ls(&o))));
    }

    fn join(&self, name: &str) -> String {
        if self.cwd.ends_with('/') {
            format!("{}{name}", self.cwd)
        } else {
            format!("{}/{name}", self.cwd)
        }
    }

    fn run_op(&mut self, ctx: &egui::Context, script: String, ok: &'static str) {
        self.spawn(ctx, move |t| Msg::Done(ssh_run(&t, &script).map(|_| ok.to_string())));
    }

    fn poll(&mut self, ctx: &egui::Context) {
        while let Ok(m) = self.rx.try_recv() {
            if !matches!(m, Msg::Note(_) | Msg::Progress(..) | Msg::TransferEnd(_)) {
                self.busy = self.busy.saturating_sub(1);
            }
            match m {
                Msg::Listing(Ok((cwd, e))) => {
                    self.connected = true;
                    self.path_edit = cwd.clone();
                    // the refresh after a failed operation must not wipe its error
                    if cwd != self.cwd || !self.status.starts_with('⚠') {
                        self.status = format!("{} items", e.len().saturating_sub(1));
                    }
                    if cwd != self.cwd {
                        self.selected.clear();
                        self.anchor = None;
                    }
                    self.selected.retain(|n| e.iter().any(|x| &x.name == n));
                    self.cwd = cwd;
                    self.entries = e;
                }
                Msg::Listing(Err(e)) => {
                    if self.connected {
                        self.status = format!("⚠ {e}");
                    }
                }
                Msg::Note(s) => self.status = s,
                Msg::Progress(id, label, progress) => match self.transfers.iter_mut().find(|t| t.id == id) {
                    Some(t) => t.progress = progress,
                    None => self.transfers.push(Transfer { id, label, progress }),
                },
                Msg::TransferEnd(id) => self.transfers.retain(|t| t.id != id),
                Msg::Done(r) => {
                    self.status = match r {
                        Ok(s) => s,
                        Err(e) => format!("⚠ {e}"),
                    };
                    let cwd = self.cwd.clone();
                    self.list(ctx, &cwd);
                }
            }
        }
        // Retry until the ControlMaster socket is up (user may still be typing a password).
        if !self.connected && self.busy == 0 && self.last_try.is_none_or(|t| t.elapsed() > Duration::from_secs(2)) {
            self.last_try = Some(Instant::now());
            let cwd = self.cwd.clone();
            self.list(ctx, &cwd);
        }
        if !self.connected {
            ctx.request_repaint_after(Duration::from_millis(500));
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, dnd: &mut crate::dnd::Dnd) {
        let ctx = ui.ctx().clone();
        self.poll(&ctx);
        let dir_rows = std::mem::take(&mut self.dir_rows);
        let hover_dir = self.drop_hover.and_then(|p| dir_rows.iter().find(|(r, _)| r.contains(p))).map(|(_, n)| n.clone());

        ui.horizontal(|ui| {
            let b = |ui: &mut egui::Ui, icon: &str, tip: &str| ui.small_button(icon).on_hover_text(tip).clicked();
            if b(ui, "⬆", "Parent directory") {
                let p = self.join("..");
                self.list(&ctx, &p);
            }
            if b(ui, "🏠", "Home directory") {
                self.list(&ctx, "~");
            }
            if b(ui, "🔄", "Refresh") {
                let c = self.cwd.clone();
                self.list(&ctx, &c);
            }
            if b(ui, "📥", "Download selected") {
                self.download(&ctx);
            }
            if b(ui, "📤", "Upload files to current folder") {
                self.upload(&ctx);
            }
            if b(ui, "📁", "New folder") {
                self.new_dir = Some(String::new());
            }
            if b(ui, "🗑", "Delete selected") {
                if !self.selected.is_empty() {
                    self.confirm_delete = Some(self.selected.iter().cloned().collect());
                }
            }
            if b(ui, "↪", "cd terminal here") {
                self.follow_cd = Some(self.cwd.clone());
            }
        });
        let r = ui.add(egui::TextEdit::singleline(&mut self.path_edit).desired_width(f32::INFINITY).hint_text("/path"));
        if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            let p = self.path_edit.clone();
            self.list(&ctx, &p);
        }
        ui.add(egui::TextEdit::singleline(&mut self.filter).desired_width(f32::INFINITY).hint_text("🔍 filter"));

        if let Some(name) = &mut self.new_dir {
            let mut done = None;
            ui.horizontal(|ui| {
                let r = ui.text_edit_singleline(name);
                r.request_focus();
                if ui.button("Create").clicked() || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))) {
                    done = Some(true);
                }
                if ui.button("✖").clicked() {
                    done = Some(false);
                }
            });
            if let Some(ok) = done {
                let n = self.new_dir.take().unwrap_or_default();
                if ok && !n.is_empty() {
                    let p = self.join(&n);
                    self.run_op(&ctx, format!("mkdir -p {}", quote(&p)), "Folder created");
                }
            }
        }
        if let Some(names) = self.confirm_delete.clone() {
            ui.horizontal(|ui| {
                ui.colored_label(theme::RED, format!("Delete {}?", item_label(&names)));
                if ui.button("Yes").clicked() {
                    let paths: Vec<String> = names.iter().map(|n| quote(&self.join(n))).collect();
                    self.run_op(&ctx, format!("rm -rf -- {}", paths.join(" ")), "Deleted");
                    self.confirm_delete = None;
                }
                if ui.button("No").clicked() {
                    self.confirm_delete = None;
                }
            });
        }
        if let Some((old, new)) = &mut self.rename {
            let mut done = None;
            ui.horizontal(|ui| {
                let r = ui.text_edit_singleline(new);
                if ui.button("Rename").clicked() || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))) {
                    done = Some((old.clone(), new.clone()));
                }
                if ui.button("✖").clicked() {
                    done = Some((String::new(), String::new()));
                }
            });
            if let Some((o, n)) = done {
                self.rename = None;
                if !o.is_empty() && !n.is_empty() && o != n {
                    let s = format!("mv -- {} {}", quote(&self.join(&o)), quote(&self.join(&n)));
                    self.run_op(&ctx, s, "Renamed");
                }
            }
        }
        ui.separator();

        if !self.connected {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(RichText::new(&self.status).color(theme::TEXT_DIM));
            });
            return;
        }

        let filter = self.filter.to_lowercase();
        let mut nav: Option<String> = None;
        let mut download: Option<String> = None;
        let mut download_selected = false;
        let mut copy_out = false;
        let mut moved: Option<(Vec<String>, String)> = None;
        let mut clicked: Option<String> = None;
        let names: Vec<String> = self.entries.iter().filter(|e| e.name != ".." && (filter.is_empty() || e.name.to_lowercase().contains(&filter))).map(|e| e.name.clone()).collect();
        let row_h = 20.0;
        let entries: Vec<Entry> = self
            .entries
            .iter()
            .filter(|e| filter.is_empty() || e.name.to_lowercase().contains(&filter))
            .cloned()
            .collect();
        egui::ScrollArea::vertical().auto_shrink([false, false]).scroll_source(egui::scroll_area::ScrollSource { drag: false, ..egui::scroll_area::ScrollSource::ALL }).max_height(ui.available_height() - 22.0 - TRANSFER_ROW_H * self.transfers.len().min(MAX_TRANSFER_ROWS) as f32).show_rows(
            ui,
            row_h,
            entries.len(),
            |ui, range| {
                for e in &entries[range] {
                    let icon = if e.name == ".." {
                        "⬆"
                    } else if e.is_dir {
                        "📁"
                    } else if e.is_link {
                        "🔗"
                    } else {
                        file_icon(&e.name)
                    };
                    let sel = self.selected.contains(&e.name);
                    ui.horizontal(|ui| {
                        // Custom row: left-aligned name, right-aligned size, full-width hit area.
                        let sense = if e.name == ".." { egui::Sense::click() } else { egui::Sense::click_and_drag() };
                        let (rect, r) = ui.allocate_exact_size(egui::vec2(ui.available_width(), row_h), sense);
                        // a selected row brings the rest of the selection along
                        if r.dragged() {
                            r.dnd_set_drag_payload(RowDrag(if sel { self.selected.iter().cloned().collect() } else { vec![e.name.clone()] }));
                        }
                        let is_dir = e.is_dir || e.name == "..";
                        if is_dir {
                            self.dir_rows.push((rect, e.name.clone()));
                        }
                        let row_hover = r.dnd_hover_payload::<RowDrag>().is_some_and(|d| !d.0.contains(&e.name));
                        if let Some(d) = r.dnd_release_payload::<RowDrag>() {
                            if is_dir && !d.0.contains(&e.name) {
                                moved = Some((d.0.clone(), e.name.clone()));
                            }
                        }
                        let p = ui.painter_at(rect);
                        if is_dir && (row_hover || hover_dir.as_deref() == Some(e.name.as_str())) {
                            p.rect_filled(rect, 3.0, theme::SELECTION);
                            p.rect_stroke(rect, 3.0, egui::Stroke::new(1.0_f32, theme::ACCENT), egui::StrokeKind::Inside);
                        } else if sel {
                            p.rect_filled(rect, 3.0, theme::SELECTION);
                        } else if r.hovered() {
                            p.rect_filled(rect, 3.0, theme::HOVER);
                        }
                        let font = egui::TextStyle::Body.resolve(ui.style());
                        let size_text = if e.is_dir || e.name == ".." { String::new() } else { human(e.size) };
                        let size_w = if size_text.is_empty() {
                            0.0
                        } else {
                            let g = p.layout_no_wrap(size_text, egui::FontId::proportional(11.0), theme::TEXT_DIM);
                            let w = g.size().x;
                            p.galley(egui::pos2(rect.right() - w - 6.0, rect.center().y - g.size().y / 2.0), g, theme::TEXT_DIM);
                            w + 12.0
                        };
                        let color = if e.is_dir || e.name == ".." { theme::ACCENT } else { theme::TEXT };
                        let mut job = egui::text::LayoutJob::single_section(
                            format!("{icon}  {}", e.name),
                            egui::TextFormat { font_id: font, color, ..Default::default() },
                        );
                        job.wrap = egui::text::TextWrapping::truncate_at_width((rect.width() - size_w - 10.0).max(20.0));
                        let g = p.layout_job(job);
                        p.galley(egui::pos2(rect.left() + 6.0, rect.center().y - g.size().y / 2.0), g, color);
                        let r = r.on_hover_text(format!("{}\n{}  {}\n{}", e.name, e.perms, e.owner, e.mtime));
                        if r.clicked() {
                            clicked = Some(e.name.clone());
                        }
                        // right-clicking outside the selection acts on that row alone
                        if r.secondary_clicked() && !sel {
                            clicked = Some(e.name.clone());
                        }
                        if r.double_clicked() {
                            if e.is_dir || e.name == ".." {
                                nav = Some(e.name.clone());
                            } else {
                                download = Some(e.name.clone());
                            }
                        }
                        r.context_menu(|ui| {
                            let many = self.selected.len() > 1;
                            if e.name != ".." && ui.button(if many { format!("📥 Download {} items", self.selected.len()) } else { "📥 Download".to_string() }).clicked() {
                                download_selected = true;
                                ui.close();
                            }
                            if e.is_dir && ui.button("📂 Open").clicked() {
                                nav = Some(e.name.clone());
                                ui.close();
                            }
                            if e.name != ".." && dnd.can_drag_out() && ui.button(if many { format!("📄 Copy {} items", self.selected.len()) } else { "📄 Copy".to_string() }).on_hover_text("Paste into a file manager or another app").clicked() {
                                copy_out = true;
                                ui.close();
                            }
                            if !many && ui.button("✏ Rename").clicked() {
                                self.rename = Some((e.name.clone(), e.name.clone()));
                                ui.close();
                            }
                            if ui.button(if many { "📋 Copy paths" } else { "📋 Copy path" }).clicked() {
                                let paths: Vec<String> = if self.selected.is_empty() { vec![self.join(&e.name)] } else { self.selected.iter().map(|n| self.join(n)).collect() };
                                ui.ctx().copy_text(paths.join("\n"));
                                ui.close();
                            }
                            if e.name != ".." && ui.button(if many { format!("🗑 Delete {} items", self.selected.len()) } else { "🗑 Delete".to_string() }).clicked() {
                                self.confirm_delete = Some(self.selected.iter().cloned().collect());
                                ui.close();
                            }
                        });
                    });
                }
            },
        );
        if let Some(n) = nav {
            let p = self.join(&n);
            self.list(&ctx, &p);
        }
        // rows hidden by the filter must not be acted on unseen
        self.selected.retain(|n| names.contains(n));
        if let Some(name) = clicked {
            let m = ctx.input(|i| i.modifiers);
            select_row(&mut self.selected, &mut self.anchor, &names, &name, m.ctrl || m.command, m.shift);
        }
        if let Some(n) = download {
            self.selected = BTreeSet::from([n]);
            self.download(&ctx);
        } else if download_selected {
            self.download(&ctx);
        }
        if copy_out {
            let names: Vec<String> = self.selected.iter().cloned().collect();
            dnd.copy_out(self.fetcher(&names, &ctx));
            self.status = format!("{} ready to paste", item_label(&names));
        }
        if let Some((rows, dir)) = moved {
            self.move_into(&ctx, &rows, &dir);
        }
        self.drag_feedback(&ctx, dnd);
        self.transfer_rows(ui);
        ui.horizontal(|ui| {
            if self.busy > 0 {
                ui.spinner();
            }
            if self.selected.len() > 1 {
                ui.label(RichText::new(format!("{} selected", self.selected.len())).small().color(theme::ACCENT));
            }
            // truncated: a long status must not stretch the side panel
            ui.add(egui::Label::new(RichText::new(&self.status).small().color(theme::TEXT_DIM)).truncate());
        });
    }

    /// One name-and-bar row per running transfer. A folder shows the file it is on.
    fn transfer_rows(&mut self, ui: &mut egui::Ui) {
        for t in self.transfers.iter().take(MAX_TRANSFER_ROWS) {
            let (title, bar) = match &t.progress {
                Some(p) => {
                    let file = p.file.rsplit('/').next().unwrap_or(&p.file);
                    let title = if file.is_empty() || file == t.label { t.label.clone() } else { format!("{}: {file}", t.label) };
                    let eta = if p.eta.is_empty() { String::new() } else { format!(" · {}", p.eta) };
                    (title, egui::ProgressBar::new(p.percent as f32 / 100.0).text(format!("{}% · {}{eta}", p.percent, p.rate)))
                }
                None => (t.label.clone(), egui::ProgressBar::new(0.0).text("Starting…")),
            };
            ui.add(egui::Label::new(RichText::new(title).small().color(theme::TEXT)).truncate());
            ui.add(bar.desired_height(14.0).fill(theme::ACCENT.gamma_multiply(0.6)));
        }
        if self.transfers.len() > MAX_TRANSFER_ROWS {
            ui.label(RichText::new(format!("+{} more", self.transfers.len() - MAX_TRANSFER_ROWS)).small().color(theme::TEXT_DIM));
        }
    }

    fn is_dir(&self, name: &str) -> bool {
        self.entries.iter().any(|e| e.name == name && e.is_dir)
    }

    fn download(&mut self, ctx: &egui::Context) {
        if self.selected.is_empty() {
            return;
        }
        let Some(dir) = rfd::FileDialog::new().set_title("Download to folder").pick_folder() else { return };
        let local = dir.display().to_string();
        self.status = format!("Downloading {} item(s)…", self.selected.len());
        for name in self.selected.clone() {
            let is_dir = self.is_dir(&name);
            let remote = format!("{}:{}", self.target.destination, self.join(&name));
            let local = local.clone();
            let (tx, ctx2) = (self.tx.clone(), ctx.clone());
            self.spawn(ctx, move |t| Msg::Done(scp(&t, &name, &remote, &local, is_dir, &tx, &ctx2)));
        }
    }

    fn upload(&mut self, ctx: &egui::Context) {
        let Some(files) = rfd::FileDialog::new().set_title("Upload files").pick_files() else { return };
        let cwd = self.cwd.clone();
        self.upload_paths(ctx, files, &cwd);
    }

    fn upload_paths(&mut self, ctx: &egui::Context, files: Vec<PathBuf>, dir: &str) {
        let dest = upload_dest(&self.target.destination, dir);
        self.status = format!("Uploading {} item(s)…", files.len());
        for f in files {
            let d = dest.clone();
            let src = f.display().to_string();
            let recursive = f.is_dir();
            let label = f.file_name().map_or_else(|| src.clone(), |n| n.to_string_lossy().into_owned());
            let (tx, ctx2) = (self.tx.clone(), ctx.clone());
            self.spawn(ctx, move |t| Msg::Done(scp(&t, &label, &src, &d, recursive, &tx, &ctx2)));
        }
    }

    /// Uploads files dropped from another application: into the folder row under `pos`
    /// when there is one, otherwise the current folder.
    pub fn upload_drop(&mut self, ctx: &egui::Context, files: Vec<PathBuf>, pos: Option<egui::Pos2>) -> Result<(), String> {
        if !self.connected {
            return Err("Not connected yet, so there is nowhere to upload to".into());
        }
        let dir = self.drop_dir(pos);
        self.upload_paths(ctx, files, &dir);
        Ok(())
    }

    pub fn drop_dir(&self, pos: Option<egui::Pos2>) -> String {
        let row = pos.and_then(|p| self.dir_rows.iter().find(|(r, _)| r.contains(p)));
        row.map_or_else(|| self.cwd.clone(), |(_, n)| self.join(n))
    }

    fn move_into(&mut self, ctx: &egui::Context, names: &[String], dir: &str) {
        let dir = self.join(dir);
        let moves: Vec<(String, String, String)> = names.iter().map(|n| (quote(n), quote(&self.join(n)), quote(&format!("{dir}/{n}")))).collect();
        // nothing moves unless everything can
        let mut script = String::new();
        for (name, _, dest) in &moves {
            script += &format!("if [ -e {dest} ]; then echo {name} already exists there >&2; exit 1; fi\n");
        }
        for (_, src, dest) in &moves {
            script += &format!("mv -- {src} {dest} || exit 1\n");
        }
        self.run_op(ctx, script, "Moved");
    }

    /// Fetches rows to the local cache when another application asks for them. Each call gets
    /// its own directory: scp -r into an existing copy of a folder would nest inside it.
    fn fetcher(&self, names: &[String], ctx: &egui::Context) -> crate::dnd::Provider {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let dir = crate::dnd::drag_out_dir().join(format!("{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        let items: Vec<(String, String, bool)> = names.iter().map(|n| (n.clone(), format!("{}:{}", self.target.destination, self.join(n)), self.is_dir(n))).collect();
        let (target, tx, ctx2) = (self.target.clone(), self.tx.clone(), ctx.clone());
        Box::new(move || {
            let mut copied = vec![];
            let mut note = format!("Copied {} item(s) out", items.len());
            for (name, remote, is_dir) in &items {
                let local = dir.join(name);
                match std::fs::create_dir_all(&dir).map_err(|e| e.to_string()).and_then(|_| scp(&target, name, remote, &local.display().to_string(), *is_dir, &tx, &ctx2)) {
                    Ok(_) => copied.push(local),
                    Err(e) => note = format!("⚠ {e}"),
                }
            }
            let _ = tx.send(Msg::Note(note));
            ctx2.request_repaint();
            copied
        })
    }

    /// Shows what is being dragged, and passes the drag to the desktop once it leaves the window.
    fn drag_feedback(&mut self, ctx: &egui::Context, dnd: &mut crate::dnd::Dnd) {
        let Some(drag) = egui::DragAndDrop::payload::<RowDrag>(ctx) else { return };
        crate::dnd::ghost(ctx, &item_label(&drag.0));
        let outside = ctx.pointer_latest_pos().is_some_and(|p| !ctx.screen_rect().contains(p));
        if !outside || !dnd.can_drag_out() {
            return;
        }
        let started = dnd.drag_out(self.fetcher(&drag.0, ctx));
        if started {
            egui::DragAndDrop::clear_payload(ctx);
            ctx.stop_dragging();
        }
    }
}

/// `'name'` for one item, `N items` for several.
fn item_label(names: &[String]) -> String {
    match names {
        [one] => format!("'{one}'"),
        _ => format!("{} items", names.len()),
    }
}

/// Explorer-style selection: a plain click picks one row, Ctrl toggles a row, Shift extends
/// from the last clicked row, and Ctrl+Shift adds the range. `names` are the rows in display order.
pub fn select_row<T: Ord + Clone>(selected: &mut BTreeSet<T>, anchor: &mut Option<T>, names: &[T], name: &T, ctrl: bool, shift: bool) {
    let pos = |n: &T| names.iter().position(|x| x == n);
    // `..` is a way out, not a file
    let Some(to) = pos(name) else {
        if !ctrl && !shift {
            selected.clear();
            *anchor = None;
        }
        return;
    };
    if shift {
        let from = anchor.as_ref().and_then(pos).unwrap_or(to);
        if !ctrl {
            selected.clear();
        }
        selected.extend(names[from.min(to)..=from.max(to)].iter().cloned());
        *anchor = Some(names[from].clone());
    } else {
        if ctrl {
            if !selected.remove(name) {
                selected.insert(name.clone());
            }
        } else {
            *selected = BTreeSet::from([name.clone()]);
        }
        *anchor = Some(name.clone());
    }
}

/// `scp` talks SFTP since OpenSSH 9, so remote paths go through no shell and take no quoting.
fn upload_dest(destination: &str, dir: &str) -> String {
    format!("{destination}:{}/", dir.trim_end_matches('/'))
}

fn file_icon(name: &str) -> &'static str {
    let ext = name.rsplit('.').next().unwrap_or("").to_lowercase();
    match ext.as_str() {
        "png" | "jpg" | "jpeg" | "gif" | "svg" | "bmp" | "webp" => "🖼",
        "zip" | "gz" | "tgz" | "xz" | "bz2" | "7z" | "rar" | "tar" | "zst" => "📦",
        "sh" | "bash" | "py" | "rs" | "c" | "h" | "cpp" | "js" | "ts" | "go" | "pl" | "rb" => "📜",
        "conf" | "cfg" | "ini" | "toml" | "yaml" | "yml" | "json" | "xml" => "⚙",
        "log" | "txt" | "md" => "📝",
        "mp3" | "wav" | "flac" | "ogg" => "🎵",
        "mp4" | "mkv" | "avi" | "mov" | "webm" => "🎞",
        "pdf" => "📕",
        _ => "📄",
    }
}

// ---------------------------------------------------------------- monitoring

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub load: String,
    pub cpus: String,
    pub mem_used: u64,
    pub mem_total: u64,
    pub disk_used: String,
    pub disk_total: String,
    pub disk_pct: u32,
    pub uptime: String,
    pub user: String,
    pub host: String,
    /// (cpu total, cpu idle, rx bytes, tx bytes) counters for the charts
    pub counters: Option<(u64, u64, u64, u64)>,
}

pub struct Monitor {
    target: SshTarget,
    rx: Receiver<Option<Stats>>,
    tx: Sender<Option<Stats>>,
    pub stats: Option<Stats>,
    /// CPU / RAM / network history for the sparklines.
    pub history: crate::charts::History,
    last: Option<Instant>,
    pending: bool,
}

const TRANSFER_ROW_H: f32 = 40.0;
const MAX_TRANSFER_ROWS: usize = 4;

const MONITOR_SCRIPT: &str = "cut -d' ' -f1-3 /proc/loadavg; nproc 2>/dev/null || echo ?; \
free -m 2>/dev/null | awk 'NR==2{print $3, $2}'; \
df -h / 2>/dev/null | awk 'NR==2{print $3, $2, $5}'; \
(uptime -p 2>/dev/null || uptime) | sed 's/^up //'; whoami; hostname; \
head -1 /proc/stat; cat /proc/net/dev 2>/dev/null";

impl Monitor {
    pub fn new(target: SshTarget) -> Self {
        let (tx, rx) = channel();
        Self { target, rx, tx, stats: None, history: Default::default(), last: None, pending: false }
    }

    pub fn poll(&mut self, ctx: &egui::Context) {
        while let Ok(s) = self.rx.try_recv() {
            self.pending = false;
            if let Some(s) = s {
                if let Some((cpu_total, cpu_idle, rx, tx)) = s.counters {
                    let mem = (s.mem_total > 0).then_some((s.mem_used * 1024, s.mem_total * 1024));
                    self.history.sample(crate::charts::Counters { cpu_total, cpu_idle, rx, tx, at: Instant::now() }, mem);
                }
                self.stats = Some(s);
            }
        }
        if !self.pending && self.last.is_none_or(|t| t.elapsed() > Duration::from_secs(2)) {
            self.last = Some(Instant::now());
            self.pending = true;
            let tx = self.tx.clone();
            let t = self.target.clone();
            let ctx = ctx.clone();
            std::thread::spawn(move || {
                let s = ssh_run(&t, MONITOR_SCRIPT).ok().map(|o| parse_stats(&o));
                let _ = tx.send(s);
                ctx.request_repaint();
            });
        }
        ctx.request_repaint_after(Duration::from_secs(2));
    }
}

fn parse_stats(o: &str) -> Stats {
    let l: Vec<&str> = o.lines().collect();
    let g = |i: usize| l.get(i).copied().unwrap_or("").trim().to_string();
    let mem: Vec<u64> = g(2).split_whitespace().filter_map(|x| x.parse().ok()).collect();
    let disk: Vec<String> = g(3).split_whitespace().map(str::to_string).collect();
    Stats {
        load: g(0),
        cpus: g(1),
        mem_used: mem.first().copied().unwrap_or(0),
        mem_total: mem.get(1).copied().unwrap_or(0),
        disk_used: disk.first().cloned().unwrap_or_default(),
        disk_total: disk.get(1).cloned().unwrap_or_default(),
        disk_pct: disk.get(2).and_then(|p| p.trim_end_matches('%').parse().ok()).unwrap_or(0),
        uptime: g(4),
        user: g(5),
        host: g(6),
        counters: l.get(7).and_then(|c| crate::charts::parse_cpu(c)).map(|(t, i)| {
            let (rx, tx) = crate::charts::parse_net_dev(&l.get(8..).map(|r| r.join("\n")).unwrap_or_default());
            (t, i, rx, tx)
        }),
    }
}

/// The "remote monitoring" strip drawn under SSH terminals: compact chips (details
/// in tooltips) plus CPU / RAM / network sparklines.
pub fn monitor_bar(ui: &mut egui::Ui, s: &Stats, h: &crate::charts::History) {
    let chip = |ui: &mut egui::Ui, icon: &str, text: String, color: Color32, tip: String| {
        egui::Frame::new()
            .fill(color.gamma_multiply(0.22))
            .stroke(egui::Stroke::new(1.0_f32, color.gamma_multiply(0.6)))
            .corner_radius(3)
            .inner_margin(egui::Margin::symmetric(6, 1))
            .show(ui, |ui| ui.label(RichText::new(format!("{icon} {text}")).small().color(theme::TEXT)))
            .response
            .on_hover_text(tip);
    };
    ui.horizontal(|ui| {
        chip(ui, "🖥", s.host.clone(), theme::ACCENT, format!("{}@{}
up {}", s.user, s.host, s.uptime));
        let load1: f32 = s.load.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0.0);
        let cpus: f32 = s.cpus.parse().unwrap_or(1.0);
        let lc = if load1 / cpus > 0.9 { theme::RED } else if load1 / cpus > 0.6 { theme::ORANGE } else { theme::GREEN };
        chip(ui, "⚡", format!("{load1:.2}"), lc, format!("load average {} (1, 5, 15 min)
{} CPUs", s.load, s.cpus));
        crate::charts::stat_charts(ui, h, 2);
        let dc = if s.disk_pct > 90 { theme::RED } else if s.disk_pct > 75 { theme::ORANGE } else { theme::GREEN };
        chip(ui, "💽", format!("{}%", s.disk_pct), dc, format!("/ : {} used of {}", s.disk_used, s.disk_total));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gnu_ls_with_time_style() {
        let out = "/home/u\ntotal 12\n\
drwxr-xr-x 5 u u 4096 2026-10-01_12:00 .\n\
drwxr-xr-x 3 root root 4096 2026-09-01_08:00 ..\n\
-rw-r--r-- 1 u u 1234 2026-10-02_09:30 my file.txt\n\
lrwxrwxrwx 1 u u 7 2026-10-02_09:30 link -> target\n\
drwxr-xr-x 2 u u 4096 2026-10-03_10:00 Docs\n";
        let (cwd, e) = parse_ls(out);
        assert_eq!(cwd, "/home/u");
        let names: Vec<&str> = e.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, ["..", "Docs", "link", "my file.txt"]);
        let f = e.iter().find(|x| x.name == "my file.txt").unwrap();
        assert_eq!((f.size, f.mtime.as_str(), f.is_dir), (1234, "2026-10-02 09:30", false));
        assert!(e.iter().find(|x| x.name == "link").unwrap().is_link);
    }

    #[test]
    fn parses_busybox_ls() {
        let out = "/\n-rw-r--r--    1 root     root           42 Jan  1 00:00 a b\n";
        let (_, e) = parse_ls(out);
        assert_eq!(e[0].name, "a b");
        assert_eq!(e[0].size, 42);
    }

    #[test]
    fn quoting_and_sizes() {
        assert_eq!(quote("it's"), "'it'\\''s'");
        assert_eq!(human(512), "512 B");
        assert_eq!(human(1536), "1.5 KB");
    }

    #[test]
    fn ctrl_and_shift_select_rows() {
        let names: Vec<String> = ["a", "b", "c", "d", "e"].map(String::from).to_vec();
        let (mut sel, mut anchor) = (BTreeSet::new(), None);
        let mut click = |n: &str, ctrl, shift| {
            select_row(&mut sel, &mut anchor, &names, &n.to_string(), ctrl, shift);
            sel.iter().cloned().collect::<Vec<_>>().join("")
        };
        assert_eq!(click("b", false, false), "b");
        assert_eq!(click("d", true, false), "bd");
        assert_eq!(click("b", true, false), "d");
        assert_eq!(click("b", false, false), "b");
        assert_eq!(click("d", false, true), "bcd");
        assert_eq!(click("a", false, true), "ab", "the range pivots on the same anchor");
        assert_eq!(click("e", true, false), "abe");
        assert_eq!(click("c", true, true), "abcde", "ctrl+shift adds to the selection");
        assert_eq!(click("..", true, false), "abcde");
        assert_eq!(click("..", false, false), "");
    }

    #[test]
    fn reads_scp_progress_lines() {
        let p = parse_progress("my 50% file.tar.zst       45%  120MB  12.3MB/s   00:12 ETA").unwrap();
        assert_eq!(p, Progress { file: "my 50% file.tar.zst".into(), percent: 45, rate: "12.3MB/s".into(), eta: "00:12".into() });
        let done = parse_progress("a.bin 100%  293KB 512.0KB/s   00:00    ").unwrap();
        assert_eq!((done.percent, done.eta.as_str()), (100, "00:00"));
        let stalled = parse_progress("a.bin 10%  1MB  0.0KB/s - stalled -").unwrap();
        assert_eq!(stalled.eta, "");
        assert_eq!(parse_progress("Warning: 50% of nothing"), None);
    }

    #[test]
    fn upload_paths_are_not_shell_quoted() {
        assert_eq!(upload_dest("u@h", "/srv/it's here"), "u@h:/srv/it's here/");
        assert_eq!(upload_dest("u@h", "/"), "u@h:/");
    }

    #[test]
    fn parses_monitor_output() {
        let s = parse_stats(
            "0.50 0.40 0.30\n4\n1024 4096\n10G 50G 20%\n2 hours\nroot\nweb1\ncpu  10 0 10 80 0 0 0 0\nInter-|\n face |\n  eth0: 300 1 0 0 0 0 0 0 400 1 0 0 0 0 0 0\n",
        );
        assert_eq!((s.mem_used, s.mem_total, s.disk_pct, s.host.as_str()), (1024, 4096, 20, "web1"));
        assert_eq!(s.counters, Some((100, 80, 300, 400)));
    }
}
