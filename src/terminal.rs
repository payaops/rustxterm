//! Embedded terminal: alacritty_terminal for emulation + PTY, egui for drawing.

use crate::config::{CursorStyle, Settings};
use crate::session::SshTarget;
use crate::theme::Palette;
use alacritty_terminal::event::{Event, EventListener, WindowSize};
use alacritty_terminal::event_loop::{EventLoop, EventLoopSender, Msg};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Line, Point, Side};
use alacritty_terminal::selection::{Selection, SelectionType};
use alacritty_terminal::sync::FairMutex;
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::test::TermSize;
use alacritty_terminal::term::{self, point_to_viewport, viewport_to_point, Term, TermMode};
use alacritty_terminal::tty;
use alacritty_terminal::vte::ansi::{self, Color, CursorShape, NamedColor, Processor, Rgb};
use egui::{Color32, FontId, Key, Modifiers, Pos2, Rect, Sense, Stroke, Vec2};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};


#[derive(Clone)]
struct Listener {
    tx: Sender<Event>,
    ctx: egui::Context,
}

impl EventListener for Listener {
    fn send_event(&self, event: Event) {
        if !matches!(event, Event::Wakeup) {
            let _ = self.tx.send(event);
        }
        self.ctx.request_repaint();
    }
}

#[derive(Default)]
pub struct TermOutput {
    /// Bytes produced by the user (keyboard/paste) — the app routes them
    /// to this terminal or, with MultiExec, to every terminal.
    pub input: Vec<u8>,
    pub close: bool,
    pub restart: bool,
    pub save: bool,
    pub find: bool,
    pub clicked: bool,
}

pub struct Terminal {
    term: Arc<FairMutex<Term<Listener>>>,
    /// Our own handle on the PTY's terminal side; see `hold_pty_slave`.
    _slave: Option<std::fs::File>,
    sender: EventLoopSender,
    events: Receiver<Event>,
    pub title: Option<String>,
    pub exited: bool,

    pub bell_at: Option<Instant>,
    /// The program exited; the "Session stopped" banner waits for `Event::Exit`.
    child_exit_at: Option<Instant>,
    cols: usize,
    rows: usize,
    cell: Vec2,
    scroll_accum: f32,
    selecting: bool,
    mouse_down_btn: Option<u8>,
    /// Last keyboard input (Alacritty's cursor blink_timeout counts from here).
    last_input: Instant,
    /// Stable widget id so keyboard focus survives layout changes.
    widget_id: egui::Id,
}

/// Open the terminal side of the PTY and keep it open. Once every process has
/// closed it, alacritty's last read after the program exits fails with EIO and
/// throws away what it had read but not parsed yet (it does that whenever the
/// UI holds the terminal lock at that moment), so a program's last words, such as
/// ssh or proxy errors, could vanish. While we hold it, that read waits instead.
fn hold_pty_slave(master: &std::fs::File) -> Option<std::fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let mut name = [0 as libc::c_char; 128];
    if unsafe { libc::ptsname_r(master.as_raw_fd(), name.as_mut_ptr(), name.len()) } != 0 {
        return None;
    }
    let path = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }.to_str().ok()?.to_string();
    std::fs::OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOCTTY).open(path).ok()
}

impl Terminal {
    pub fn spawn(
        ctx: &egui::Context,
        id: u64,
        program: &str,
        args: &[String],
        cwd: Option<std::path::PathBuf>,
        _ssh: Option<SshTarget>,
        scrollback: usize,
        extra_env: Vec<(String, String)>,
    ) -> std::io::Result<Self> {
        let (tx, rx) = channel();
        let listener = Listener { tx, ctx: ctx.clone() };
        let mut env = HashMap::new();
        env.insert("TERM".to_string(), "xterm-256color".to_string());
        env.insert("COLORTERM".to_string(), "truecolor".to_string());
        env.insert("TERM_PROGRAM".to_string(), "RustXterm".to_string());
        let alac = crate::alacritty::active();
        if let Some(a) = &alac {
            env.extend(a.env.clone());
        }
        let scrollback = alac.as_ref().and_then(|a| a.history).unwrap_or(scrollback);
        if let Some(sock) = crate::keys::agent_sock() {
            env.insert("SSH_AUTH_SOCK".to_string(), sock);
        }
        env.extend(extra_env);
        let opts = tty::Options {
            shell: Some(tty::Shell::new(program.to_string(), args.to_vec())),
            working_directory: cwd.or_else(dirs::home_dir),
            drain_on_exit: true,
            env,
        };
        let ws = WindowSize { num_lines: 24, num_cols: 80, cell_width: 8, cell_height: 16 };
        let pty = tty::new(&opts, ws, id)?;
        let slave = hold_pty_slave(pty.file());
        let config = term::Config { scrolling_history: scrollback, ..Default::default() };
        let term = Arc::new(FairMutex::new(Term::new(config, &TermSize::new(80, 24), listener.clone())));
        let ev = EventLoop::new(term.clone(), listener, pty, true, false)?;
        let sender = ev.channel();
        ev.spawn();
        Ok(Self {
            _slave: slave,
            term,
            sender,
            events: rx,
            title: None,
            exited: false,

            bell_at: None,
            child_exit_at: None,
            cols: 80,
            rows: 24,
            cell: Vec2::new(8.0, 16.0),
            scroll_accum: 0.0,
            selecting: false,
            mouse_down_btn: None,
            last_input: Instant::now(),
            widget_id: egui::Id::new(("rustxterm-terminal", id)),
        })
    }

    /// Cursor still blinking? (Alacritty stops after `blink_timeout` idle seconds.)
    fn blinking(&self, settings: &Settings) -> bool {
        let t = settings.runtime.blink_timeout_s;
        t == 0 || self.last_input.elapsed().as_secs() < t
    }

    pub fn write(&self, bytes: &[u8]) {
        if !self.exited && !bytes.is_empty() {
            let _ = self.sender.send(Msg::Input(Cow::Owned(bytes.to_vec())));
        }
    }

    pub fn paste(&self, text: &str) {
        self.write(&paste_bytes(text, *self.term.lock().mode()));
    }

    pub fn shutdown(&self) {
        let _ = self.sender.send(Msg::Shutdown);
    }

    /// Feed bytes straight into the emulator (used for local status messages).
    fn local_echo(&self, text: &str) {
        let mut term = self.term.lock();
        let mut p: Processor = Processor::new();
        p.advance(&mut *term, text.as_bytes());
    }

    pub fn clear_scrollback(&self) {
        use alacritty_terminal::vte::ansi::Handler;
        let mut term = self.term.lock();
        term.clear_screen(ansi::ClearMode::Saved);
    }

    pub fn reset(&self) {
        self.local_echo("\x1bc");
        self.write(b"\x0c");
    }

    /// Absolute buffer row of the cursor (stable while output scrolls) and the
    /// text left of the cursor — used to spot login prompts.
    pub fn cursor_line(&self) -> (i64, String) {
        let term = self.term.lock();
        let cur = term.grid().cursor.point;
        let row = &term.grid()[cur.line];
        let text: String = (0..cur.column.0.min(term.columns())).map(|c| row[Column(c)].c).collect();
        (term.history_size() as i64 + cur.line.0 as i64, text)
    }

    /// Text from absolute row `from` down to the cursor row.
    pub fn text_since(&self, from: i64) -> String {
        let term = self.term.lock();
        let history = term.history_size() as i64;
        let cur = term.grid().cursor.point.line.0 as i64;
        let first = (from - history).max(-history);
        let mut out = String::new();
        for l in first..=cur {
            let row = &term.grid()[Line(l as i32)];
            let text: String = (0..term.columns()).map(|c| row[Column(c)].c).collect();
            out.push_str(text.trim_end());
            out.push('\n');
        }
        out
    }

    pub fn selection_text(&self) -> Option<String> {
        self.term.lock().selection_to_string()
    }

    pub fn select_all(&self) {
        let mut term = self.term.lock();
        let top = term.topmost_line();
        let bottom = term.bottommost_line();
        let cols = term.columns();
        let mut sel = Selection::new(SelectionType::Simple, Point::new(top, Column(0)), Side::Left);
        sel.update(Point::new(bottom, Column(cols.saturating_sub(1))), Side::Right);
        term.selection = Some(sel);
    }

    /// Whole buffer (scrollback + screen) as text.
    pub fn contents(&self) -> String {
        let mut term = self.term.lock();
        let prev = term.selection.take();
        let top = term.topmost_line();
        let bottom = term.bottommost_line();
        let cols = term.columns();
        let mut sel = Selection::new(SelectionType::Lines, Point::new(top, Column(0)), Side::Left);
        sel.update(Point::new(bottom, Column(cols.saturating_sub(1))), Side::Right);
        term.selection = Some(sel);
        let s = term.selection_to_string().unwrap_or_default();
        term.selection = prev;
        s
    }

    /// Search the buffer and scroll so the last match is visible. Returns match count.
    pub fn find(&self, needle: &str) -> usize {
        if needle.is_empty() {
            return 0;
        }
        let text = self.contents();
        let lower = needle.to_lowercase();
        let lines: Vec<&str> = text.lines().collect();
        let hits: Vec<usize> =
            lines.iter().enumerate().filter(|(_, l)| l.to_lowercase().contains(&lower)).map(|(i, _)| i).collect();
        if let Some(&last) = hits.last() {
            let mut term = self.term.lock();
            let history = term.history_size();
            let screen = term.screen_lines();
            // line index in `text` → grid line (top of history is -history)
            let grid_line = last as i32 - history as i32;
            let want_offset = if grid_line < 0 { (-grid_line) as usize + screen / 2 } else { 0 };
            term.scroll_display(Scroll::Bottom);
            term.scroll_display(Scroll::Delta(want_offset.min(history) as i32));
            let col = lines[last].to_lowercase().find(&lower).unwrap_or(0);
            let start = Point::new(Line(grid_line), Column(col));
            let mut sel = Selection::new(SelectionType::Simple, start, Side::Left);
            sel.update(Point::new(Line(grid_line), Column(col + needle.chars().count().saturating_sub(1))), Side::Right);
            term.selection = Some(sel);
        }
        hits.len()
    }

    fn drain_events(&mut self, ctx: &egui::Context, palette: &Palette) {
        while let Ok(ev) = self.events.try_recv() {
            match ev {
                Event::Title(t) => self.title = Some(t),
                Event::ResetTitle => self.title = None,
                Event::PtyWrite(s) => self.write(s.as_bytes()),
                Event::ClipboardStore(_, s) => ctx.copy_text(s),
                Event::ClipboardLoad(_, f) => {
                    let text = arboard::Clipboard::new().and_then(|mut c| c.get_text()).unwrap_or_default();
                    self.write(f(&text).as_bytes());
                }
                Event::ColorRequest(i, f) => {
                    let c = {
                        let term = self.term.lock();
                        term.colors()[i]
                    };
                    let c = c.unwrap_or_else(|| {
                        let c32 = match i {
                            256 => palette.fg,
                            257 => palette.bg,
                            258 => palette.cursor,
                            i if i < 16 => palette.ansi[i],
                            i if i < 256 => indexed(i as u8),
                            _ => palette.fg,
                        };
                        Rgb { r: c32.r(), g: c32.g(), b: c32.b() }
                    });
                    self.write(f(c).as_bytes());
                }
                Event::TextAreaSizeRequest(f) => {
                    let ws = self.window_size();
                    self.write(f(ws).as_bytes());
                }
                Event::Bell => self.bell_at = Some(Instant::now()),
                // alacritty sends ChildExit before its last read of the PTY and drops
                // that output if the terminal is locked meanwhile, so the banner
                // (which locks it) waits for Exit, sent after that read.
                Event::ChildExit(_) => {
                    self.child_exit_at.get_or_insert_with(Instant::now);
                    ctx.request_repaint_after(Duration::from_millis(350));
                }
                Event::Exit => self.show_stopped(),
                _ => {}
            }
        }
        if self.child_exit_at.is_some_and(|t| t.elapsed() > Duration::from_millis(300)) {
            self.show_stopped();
        }
    }

    fn show_stopped(&mut self) {
        if !self.exited {
            self.exited = true;
            self.local_echo(
                "\r\n\x1b[0m\x1b[1;33m───────────────────────────────────────────────\r\n\
                 \x1b[1;31mSession stopped\x1b[0m\r\n\
                 \x1b[37m    - Press \x1b[1m<Return>\x1b[0;37m to exit tab\r\n\
                 \x1b[37m    - Press \x1b[1mR\x1b[0;37m to restart session\r\n\
                 \x1b[37m    - Press \x1b[1mS\x1b[0;37m to save terminal output to file\x1b[0m\r\n",
            );
        }
    }

    fn window_size(&self) -> WindowSize {
        WindowSize {
            num_lines: self.rows as u16,
            num_cols: self.cols as u16,
            cell_width: self.cell.x as u16,
            cell_height: self.cell.y as u16,
        }
    }

    fn resize(&mut self, cols: usize, rows: usize) {
        if cols == self.cols && rows == self.rows {
            return;
        }
        self.cols = cols;
        self.rows = rows;
        self.term.lock().resize(TermSize::new(cols, rows));
        let _ = self.sender.send(Msg::Resize(self.window_size()));
    }

    /// Draw the terminal into the remaining space of `ui` and process input.
    pub fn show(&mut self, ui: &mut egui::Ui, settings: &Settings, palette: &Palette, font_size: f32, multi: bool, want_focus: bool) -> TermOutput {
        let ctx = ui.ctx().clone();
        self.drain_events(&ctx, palette);
        let mut out = TermOutput::default();

        let font = FontId::monospace(font_size);
        // Cell width = the real advance egui uses when laying out text (averaged over
        // many glyphs, so sub-pixel rounding can't make text and cursor drift apart).
        let (cw, ch) = ui.fonts(|f| {
            let g = f.layout_no_wrap("M".repeat(100), font.clone(), Color32::WHITE);
            (g.size().x / 100.0, f.row_height(&font))
        });
        self.cell = Vec2::new(cw, ch);

        let size = ui.available_size().max(Vec2::splat(20.0));
        let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
        let resp = ui.interact(rect, self.widget_id, Sense::click_and_drag());
        let id = resp.id;
        let (pad_x, pad_y) = settings.runtime.pad;
        let cols = (((rect.width() - 2.0 * pad_x) / cw).floor() as usize).max(2);
        let rows = (((rect.height() - 2.0 * pad_y) / ch).floor() as usize).max(1);
        self.resize(cols, rows);

        if want_focus {
            resp.request_focus();
        }
        if resp.clicked() || resp.drag_started() || resp.secondary_clicked() {
            resp.request_focus();
            out.clicked = true;
        }
        let focused = resp.has_focus();
        if focused {
            ui.memory_mut(|m| {
                m.set_focus_lock_filter(
                    id,
                    egui::EventFilter { tab: true, horizontal_arrows: true, vertical_arrows: true, escape: true },
                )
            });
        }

        let origin = rect.min + Vec2::new(pad_x, pad_y);
        let to_cell = |p: Pos2| -> (usize, usize, Side) {
            let x = ((p.x - origin.x) / cw).max(0.0);
            let y = ((p.y - origin.y) / ch).max(0.0);
            let col = (x as usize).min(cols - 1);
            let row = (y as usize).min(rows - 1);
            let side = if x.fract() < 0.5 { Side::Left } else { Side::Right };
            (col, row, side)
        };

        // ---- mouse ----
        let mode = *self.term.lock().mode();
        let mouse_mode = mode.intersects(TermMode::MOUSE_MODE);
        let shift = ui.input(|i| i.modifiers.shift);
        if resp.hovered() {
            let dy = ui.input(|i| i.raw_scroll_delta.y);
            if dy != 0.0 {
                self.scroll_accum += dy;
                let lines = (self.scroll_accum / ch) as i32;
                if lines != 0 {
                    self.scroll_accum -= lines as f32 * ch;
                    if mouse_mode && !shift {
                        if let Some(p) = resp.hover_pos() {
                            let (c, r, _) = to_cell(p);
                            let btn = if lines > 0 { 64 } else { 65 };
                            for _ in 0..lines.abs() {
                                out.input.extend(mouse_report(mode, btn, c, r, true));
                            }
                        }
                    } else if mode.contains(TermMode::ALT_SCREEN | TermMode::ALTERNATE_SCROLL) {
                        let seq: &[u8] = match (lines > 0, mode.contains(TermMode::APP_CURSOR)) {
                            (true, true) => b"\x1bOA",
                            (true, false) => b"\x1b[A",
                            (false, true) => b"\x1bOB",
                            (false, false) => b"\x1b[B",
                        };
                        for _ in 0..lines.abs() * 3 {
                            out.input.extend_from_slice(seq);
                        }
                    } else {
                        self.term.lock().scroll_display(Scroll::Delta(lines * 3));
                    }
                }
            }
        }

        if mouse_mode && !shift {
            if let Some(p) = resp.interact_pointer_pos().or(resp.hover_pos()) {
                let (c, r, _) = to_cell(p);
                let (pressed, released, btn) = ui.input(|i| {
                    let b = if i.pointer.button_pressed(egui::PointerButton::Primary) || i.pointer.button_released(egui::PointerButton::Primary) {
                        0
                    } else if i.pointer.button_pressed(egui::PointerButton::Middle) || i.pointer.button_released(egui::PointerButton::Middle) {
                        1
                    } else {
                        2
                    };
                    (i.pointer.any_pressed(), i.pointer.any_released(), b)
                });
                if resp.hovered() && pressed {
                    self.mouse_down_btn = Some(btn);
                    out.input.extend(mouse_report(mode, btn, c, r, true));
                } else if released {
                    if let Some(b) = self.mouse_down_btn.take() {
                        out.input.extend(mouse_report(mode, b, c, r, false));
                    }
                } else if resp.dragged() && mode.contains(TermMode::MOUSE_DRAG) {
                    if let Some(b) = self.mouse_down_btn {
                        out.input.extend(mouse_report(mode, b + 32, c, r, true));
                    }
                }
            }
        } else {
            let display_offset = self.term.lock().grid().display_offset();
            let mk = |p: Pos2| {
                let (c, r, side) = to_cell(p);
                (viewport_to_point(display_offset, Point::new(r, Column(c))), side)
            };
            if resp.drag_started_by(egui::PointerButton::Primary) {
                if let Some(p) = resp.interact_pointer_pos() {
                    let (pt, side) = mk(p);
                    self.term.lock().selection = Some(Selection::new(SelectionType::Simple, pt, side));
                    self.selecting = true;
                }
            } else if self.selecting && resp.dragged() {
                if let Some(p) = resp.interact_pointer_pos() {
                    let (pt, side) = mk(p);
                    if let Some(sel) = self.term.lock().selection.as_mut() {
                        sel.update(pt, side);
                    }
                    // auto scroll while dragging past edges
                    if p.y < rect.top() {
                        self.term.lock().scroll_display(Scroll::Delta(1));
                    } else if p.y > rect.bottom() {
                        self.term.lock().scroll_display(Scroll::Delta(-1));
                    }
                }
            }
            if self.selecting && resp.drag_stopped() {
                self.selecting = false;
                if settings.copy_on_select {
                    if let Some(s) = self.selection_text().filter(|s| !s.is_empty()) {
                        ctx.copy_text(s);
                    }
                }
            }
            if resp.double_clicked() || resp.triple_clicked() {
                if let Some(p) = resp.interact_pointer_pos() {
                    let (pt, side) = mk(p);
                    let ty = if resp.triple_clicked() { SelectionType::Lines } else { SelectionType::Semantic };
                    self.term.lock().selection = Some(Selection::new(ty, pt, side));
                    if settings.copy_on_select {
                        if let Some(s) = self.selection_text() {
                            ctx.copy_text(s);
                        }
                    }
                }
            } else if resp.clicked() {
                self.term.lock().selection = None;
            }
        }

        // Middle click pastes (X11 habit, MobaXterm does too).
        if resp.middle_clicked() {
            if let Some(t) = clipboard_text() {
                out.input.extend(paste_bytes(&t, mode));
            }
        }
        if resp.secondary_clicked() && settings.paste_on_right_click {
            if let Some(t) = clipboard_text() {
                out.input.extend(paste_bytes(&t, mode));
            }
        }

        // ---- keyboard ----
        if focused {
            let events = ui.input(|i| i.events.clone());
            let mods = ui.input(|i| i.modifiers);
            // A key bound to `chars` in the Alacritty config also produces a Text event; drop it.
            let mut swallow_text = false;
            if events.iter().any(|e| matches!(e, egui::Event::Key { pressed: true, .. } | egui::Event::Text(_))) {
                self.last_input = Instant::now();
            }
            for ev in events {
                match ev {
                    egui::Event::Text(t) => {
                        if self.exited || std::mem::take(&mut swallow_text) {
                            continue;
                        }
                        if mods.alt && !mods.ctrl {
                            out.input.push(0x1b);
                        }
                        out.input.extend_from_slice(t.as_bytes());
                    }
                    egui::Event::Copy => {
                        // Ctrl+Shift+C (or Ctrl+C with a selection) copies, plain Ctrl+C interrupts.
                        if let Some(s) = self.selection_text().filter(|s| !s.is_empty()) {
                            ctx.copy_text(s);
                            self.term.lock().selection = None;
                        } else if !mods.shift && !self.exited {
                            out.input.push(0x03);
                        }
                    }
                    egui::Event::Cut => out.input.push(0x18),
                    egui::Event::Paste(t) => out.input.extend(paste_bytes(&t, mode)),
                    egui::Event::Key { key, pressed: true, modifiers, .. } => {
                        if self.exited {
                            match key {
                                Key::Enter => out.close = true,
                                Key::R => out.restart = true,
                                Key::S => out.save = true,
                                _ => {}
                            }
                            continue;
                        }
                        if modifiers.shift && !modifiers.ctrl {
                            match key {
                                Key::PageUp => {
                                    self.term.lock().scroll_display(Scroll::PageUp);
                                    continue;
                                }
                                Key::PageDown => {
                                    self.term.lock().scroll_display(Scroll::PageDown);
                                    continue;
                                }
                                Key::Insert => {
                                    if let Some(t) = clipboard_text() {
                                        out.input.extend(paste_bytes(&t, mode));
                                    }
                                    continue;
                                }
                                _ => {}
                            }
                        }
                        let name = crate::alacritty::norm_key(key.name());
                        if let Some(b) = settings.runtime.bindings.iter().find(|b| {
                            b.key == name && b.shift == modifiers.shift && b.ctrl == modifiers.ctrl && b.alt == modifiers.alt
                        }) {
                            out.input.extend_from_slice(b.chars.as_bytes());
                            swallow_text = true;
                            continue;
                        }
                        if let Some(b) = encode_key(key, modifiers, mode.contains(TermMode::APP_CURSOR)) {
                            out.input.extend(b);
                        }
                    }
                    _ => {}
                }
            }
            if !out.input.is_empty() {
                let mut t = self.term.lock();
                t.scroll_display(Scroll::Bottom);
                if !self.selecting {
                    t.selection = None;
                }
            }
        }

        // ---- context menu ----
        if !settings.paste_on_right_click {
            resp.context_menu(|ui| {
                if ui.button("📋  Copy").clicked() {
                    if let Some(s) = self.selection_text() {
                        ui.ctx().copy_text(s);
                    }
                    ui.close();
                }
                if ui.button("📥  Paste").clicked() {
                    if let Some(t) = clipboard_text() {
                        out.input.extend(paste_bytes(&t, mode));
                    }
                    ui.close();
                }
                if ui.button("🔲  Select all").clicked() {
                    self.select_all();
                    ui.close();
                }
                ui.separator();
                if ui.button("🧹  Clear scrollback").clicked() {
                    self.clear_scrollback();
                    ui.close();
                }
                if ui.button("♻  Reset terminal").clicked() {
                    self.reset();
                    ui.close();
                }
                if ui.button("🔍  Find…").clicked() {
                    out.find = true;
                    ui.close();
                }
                if ui.button("💾  Save terminal text…").clicked() {
                    out.save = true;
                    ui.close();
                }
            });
        }

        // ---- paint ----
        self.paint(ui, rect, settings, palette, &font, cw, ch, focused, multi);
        if settings.cursor_blink && focused && self.blinking(settings) {
            ctx.request_repaint_after(std::time::Duration::from_millis(settings.runtime.blink_ms.max(50)));
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn paint(
        &self,
        ui: &egui::Ui,
        rect: Rect,
        settings: &Settings,
        palette: &Palette,
        font: &FontId,
        cw: f32,
        ch: f32,
        focused: bool,
        multi: bool,
    ) {
        let painter = ui.painter_at(rect);
        // Alacritty `window.opacity`: only the default background becomes translucent.
        painter.rect_filled(rect, 0.0, palette.bg.gamma_multiply(palette.opacity));
        let origin = rect.min + Vec2::new(settings.runtime.pad.0, settings.runtime.pad.1);
        let term = self.term.lock();
        let content = term.renderable_content();
        let display_offset = content.display_offset;
        let colors = content.colors;
        let sel = content.selection;
        let rows = self.rows;

        struct C {
            col: usize,
            ch: char,
            fg: Color32,
            bg: Color32,
            flags: Flags,
            default_fg: bool,
        }
        let mut grid: Vec<Vec<C>> = (0..rows).map(|_| Vec::with_capacity(self.cols)).collect();
        for cell in content.display_iter {
            let Some(vp) = point_to_viewport(display_offset, cell.point) else { continue };
            if vp.line >= rows {
                continue;
            }
            let flags = cell.flags;
            if flags.contains(Flags::WIDE_CHAR_SPACER) {
                continue;
            }
            let default_fg = matches!(cell.fg, Color::Named(NamedColor::Foreground));
            let mut fg_c = cell.fg;
            if settings.bold_as_bright && flags.contains(Flags::BOLD) {
                fg_c = match fg_c {
                    Color::Named(n) if (n as usize) < 8 => Color::Indexed(n as u8 + 8),
                    Color::Indexed(i) if i < 8 => Color::Indexed(i + 8),
                    c => c,
                };
            }
            let mut fg = resolve(fg_c, colors, palette);
            let mut bg = resolve(cell.bg, colors, palette);
            if flags.contains(Flags::DIM) {
                fg = fg.gamma_multiply(0.65);
            }
            if flags.contains(Flags::INVERSE) {
                std::mem::swap(&mut fg, &mut bg);
            }
            if sel.is_some_and(|s| s.contains(cell.point)) {
                bg = palette.selection_bg.unwrap_or(crate::theme::SELECTION);
                fg = palette.selection_fg.unwrap_or(Color32::WHITE);
            }
            if flags.contains(Flags::HIDDEN) {
                fg = bg;
            }
            grid[vp.line].push(C { col: vp.column.0, ch: cell.c, fg, bg, flags, default_fg });
        }

        for (r, row) in grid.iter_mut().enumerate() {
            if settings.syntax_highlight {
                highlight_row(row.iter().map(|c| c.ch).collect::<String>().as_str(), |i, color| {
                    if let Some(c) = row.get_mut(i) {
                        if c.default_fg && c.bg == palette.bg {
                            c.fg = color;
                        }
                    }
                });
            }
            let y = origin.y + r as f32 * ch;
            // backgrounds
            let mut i = 0;
            while i < row.len() {
                let bg = row[i].bg;
                let start = row[i].col;
                let mut end = start + if row[i].flags.contains(Flags::WIDE_CHAR) { 2 } else { 1 };
                let mut j = i + 1;
                while j < row.len() && row[j].bg == bg && row[j].col == end {
                    end = row[j].col + if row[j].flags.contains(Flags::WIDE_CHAR) { 2 } else { 1 };
                    j += 1;
                }
                if bg != palette.bg {
                    painter.rect_filled(
                        Rect::from_min_size(Pos2::new(origin.x + start as f32 * cw, y), Vec2::new((end - start) as f32 * cw, ch)),
                        0.0,
                        bg,
                    );
                }
                i = j;
            }
            // text: every glyph on its own grid cell, so text, cursor, selection and
            // backgrounds always line up (no drift along long lines).
            for c in row.iter() {
                let x = origin.x + c.col as f32 * cw;
                let wide = c.flags.contains(Flags::WIDE_CHAR);
                let cell_rect = Rect::from_min_size(Pos2::new(x, y), Vec2::new(if wide { 2.0 * cw } else { cw }, ch));
                if c.ch != ' ' && c.ch != '\0' && !draw_box_char(&painter, c.ch, cell_rect, c.fg) {
                    let pos = Pos2::new(x, y);
                    painter.text(pos, egui::Align2::LEFT_TOP, c.ch, font.clone(), c.fg);
                    if c.flags.contains(Flags::BOLD) {
                        painter.text(pos + Vec2::new(0.6, 0.0), egui::Align2::LEFT_TOP, c.ch, font.clone(), c.fg);
                    }
                }
                if c.flags.intersects(Flags::ALL_UNDERLINES) {
                    painter.hline(cell_rect.x_range(), y + ch - 1.5, Stroke::new(1.0_f32, c.fg));
                }
                if c.flags.contains(Flags::STRIKEOUT) {
                    painter.hline(cell_rect.x_range(), y + ch * 0.55, Stroke::new(1.0_f32, c.fg));
                }
            }
        }

        // cursor
        let cursor = content.cursor;
        if content.mode.contains(TermMode::SHOW_CURSOR) && cursor.shape != CursorShape::Hidden && !self.exited {
            if let Some(vp) = point_to_viewport(display_offset, cursor.point) {
                let blink_ms = settings.runtime.blink_ms.max(50) as u128;
                let blink_on = !settings.cursor_blink
                    || !focused
                    || !self.blinking(settings)
                    || (self.last_input.elapsed().as_millis() / blink_ms) % 2 == 0;
                let x = origin.x + vp.column.0 as f32 * cw;
                let y = origin.y + vp.line as f32 * ch;
                let r = Rect::from_min_size(Pos2::new(x, y), Vec2::new(cw, ch));
                let color = colors[NamedColor::Cursor as usize]
                    .map(|c| Color32::from_rgb(c.r, c.g, c.b))
                    .unwrap_or(palette.cursor);
                let shape = match (cursor.shape, settings.cursor) {
                    (CursorShape::Block, CursorStyle::Underline) => CursorShape::Underline,
                    (CursorShape::Block, CursorStyle::Beam) => CursorShape::Beam,
                    (s, _) => s,
                };
                if !focused {
                    painter.rect_stroke(r.shrink(0.5), 0.0, Stroke::new(1.0_f32, color), egui::StrokeKind::Inside);
                } else if blink_on {
                    match shape {
                        CursorShape::Underline => {
                            painter.rect_filled(Rect::from_min_size(Pos2::new(x, y + ch - 2.0), Vec2::new(cw, 2.0)), 0.0, color);
                        }
                        CursorShape::Beam => {
                            painter.rect_filled(Rect::from_min_size(Pos2::new(x, y), Vec2::new(2.0, ch)), 0.0, color);
                        }
                        CursorShape::HollowBlock => {
                            painter.rect_stroke(r.shrink(0.5), 0.0, Stroke::new(1.0_f32, color), egui::StrokeKind::Inside);
                        }
                        _ => {
                            painter.rect_filled(r, 0.0, color);
                            let c = term.grid()[cursor.point].c;
                            if c != ' ' {
                                painter.text(Pos2::new(x, y), egui::Align2::LEFT_TOP, c, font.clone(), palette.cursor_text.unwrap_or(palette.bg));
                            }
                        }
                    }
                }
            }
        }

        // scrollback indicator
        if display_offset > 0 {
            let txt = format!("↑ {display_offset} / {}", term.history_size());
            let galley = painter.layout_no_wrap(txt, FontId::proportional(11.0), Color32::WHITE);
            let r = Rect::from_min_size(
                Pos2::new(rect.right() - galley.size().x - 14.0, rect.top() + 4.0),
                galley.size() + Vec2::new(8.0, 4.0),
            );
            painter.rect_filled(r, 3.0, crate::theme::ACCENT_DIM);
            painter.galley(r.min + Vec2::new(4.0, 2.0), galley, Color32::WHITE);
        }
        if multi {
            painter.rect_stroke(rect.shrink(1.0), 0.0, Stroke::new(2.0_f32, crate::theme::ORANGE), egui::StrokeKind::Inside);
        }
        if let Some(t) = self.bell_at {
            let e = t.elapsed().as_secs_f32();
            if e < 0.25 {
                painter.rect_filled(rect, 0.0, Color32::from_white_alpha(((0.25 - e) * 60.0) as u8));
                ui.ctx().request_repaint();
            }
        }
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn clipboard_text() -> Option<String> {
    arboard::Clipboard::new().and_then(|mut c| c.get_text()).ok()
}

fn paste_bytes(text: &str, mode: TermMode) -> Vec<u8> {
    let text = text.replace("\r\n", "\r").replace('\n', "\r");
    if mode.contains(TermMode::BRACKETED_PASTE) {
        let clean = text.replace("\x1b[201~", "");
        format!("\x1b[200~{clean}\x1b[201~").into_bytes()
    } else {
        text.into_bytes()
    }
}

fn mouse_report(mode: TermMode, btn: u8, col: usize, row: usize, press: bool) -> Vec<u8> {
    if mode.contains(TermMode::SGR_MOUSE) {
        format!("\x1b[<{};{};{}{}", btn, col + 1, row + 1, if press { 'M' } else { 'm' }).into_bytes()
    } else {
        let b = if press { btn } else { 3 };
        let enc = |v: usize| (32 + 1 + v).min(255) as u8;
        vec![0x1b, b'[', b'M', 32 + b, enc(col), enc(row)]
    }
}

fn indexed(i: u8) -> Color32 {
    if i >= 232 {
        let v = 8 + (i - 232) * 10;
        Color32::from_rgb(v, v, v)
    } else {
        let i = i - 16;
        let f = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
        Color32::from_rgb(f(i / 36), f((i / 6) % 6), f(i % 6))
    }
}

fn resolve(c: Color, colors: &term::color::Colors, pal: &Palette) -> Color32 {
    let rgb = |r: Rgb| Color32::from_rgb(r.r, r.g, r.b);
    match c {
        Color::Spec(r) => rgb(r),
        Color::Indexed(i) => colors[i as usize].map(rgb).unwrap_or_else(|| {
            if i < 16 {
                pal.ansi[i as usize]
            } else {
                indexed(i)
            }
        }),
        Color::Named(n) => {
            let idx = n as usize;
            if let Some(r) = colors[idx] {
                return rgb(r);
            }
            match n {
                NamedColor::Foreground | NamedColor::BrightForeground => pal.fg,
                NamedColor::Background => pal.bg,
                NamedColor::Cursor => pal.cursor,
                NamedColor::DimForeground => pal.fg.gamma_multiply(0.65),
                _ if idx < 16 => pal.ansi[idx],
                _ if (NamedColor::DimBlack as usize..=NamedColor::DimWhite as usize).contains(&idx) => {
                    pal.ansi[idx - NamedColor::DimBlack as usize].gamma_multiply(0.65)
                }
                _ => pal.fg,
            }
        }
    }
}

/// MobaXterm's "standard keywords" syntax highlighting.
fn highlight_row(line: &str, mut set: impl FnMut(usize, Color32)) {
    const WORDS: &[(&str, Color32)] = &[
        ("error", crate::theme::RED),
        ("failed", crate::theme::RED),
        ("failure", crate::theme::RED),
        ("fatal", crate::theme::RED),
        ("denied", crate::theme::RED),
        ("warning", crate::theme::ORANGE),
        ("warn", crate::theme::ORANGE),
        ("success", crate::theme::GREEN),
        ("ok", crate::theme::GREEN),
        ("done", crate::theme::GREEN),
        ("passed", crate::theme::GREEN),
    ];
    let lower: Vec<char> = line.chars().map(|c| c.to_ascii_lowercase()).collect();
    let n = lower.len();
    let mut i = 0;
    while i < n {
        if lower[i].is_ascii_alphabetic() && (i == 0 || !lower[i - 1].is_ascii_alphanumeric()) {
            let mut j = i;
            while j < n && lower[j].is_ascii_alphabetic() {
                j += 1;
            }
            let word: String = lower[i..j].iter().collect();
            if let Some((_, c)) = WORDS.iter().find(|(w, _)| *w == word) {
                if j >= n || !lower[j].is_ascii_digit() {
                    for k in i..j {
                        set(k, *c);
                    }
                }
            }
            i = j;
        } else {
            i += 1;
        }
    }
}

fn encode_key(key: Key, m: Modifiers, app_cursor: bool) -> Option<Vec<u8>> {
    let param = 1 + m.shift as u8 + 2 * m.alt as u8 + 4 * m.ctrl as u8;
    let csi = |c: char| -> Vec<u8> {
        if param > 1 {
            format!("\x1b[1;{param}{c}").into_bytes()
        } else if app_cursor {
            format!("\x1bO{c}").into_bytes()
        } else {
            format!("\x1b[{c}").into_bytes()
        }
    };
    let tilde = |n: u8| -> Vec<u8> {
        if param > 1 {
            format!("\x1b[{n};{param}~").into_bytes()
        } else {
            format!("\x1b[{n}~").into_bytes()
        }
    };
    let alt = |b: Vec<u8>| if m.alt { [vec![0x1b], b].concat() } else { b };
    Some(match key {
        Key::Enter => alt(vec![b'\r']),
        Key::Tab if m.shift => b"\x1b[Z".to_vec(),
        Key::Tab => vec![b'\t'],
        Key::Backspace if m.ctrl => alt(vec![0x08]),
        Key::Backspace => alt(vec![0x7f]),
        Key::Escape => vec![0x1b],
        Key::ArrowUp => csi('A'),
        Key::ArrowDown => csi('B'),
        Key::ArrowRight => csi('C'),
        Key::ArrowLeft => csi('D'),
        Key::Home => csi('H'),
        Key::End => csi('F'),
        Key::Insert => tilde(2),
        Key::Delete => tilde(3),
        Key::PageUp => tilde(5),
        Key::PageDown => tilde(6),
        Key::F1 => b"\x1bOP".to_vec(),
        Key::F2 => b"\x1bOQ".to_vec(),
        Key::F3 => b"\x1bOR".to_vec(),
        Key::F4 => b"\x1bOS".to_vec(),
        Key::F5 => tilde(15),
        Key::F6 => tilde(17),
        Key::F7 => tilde(18),
        Key::F8 => tilde(19),
        Key::F9 => tilde(20),
        Key::F10 => tilde(21),
        Key::F11 => tilde(23),
        Key::F12 => tilde(24),
        // Ctrl+C / X / V are delivered as Copy / Cut / Paste events.
        Key::C | Key::X | Key::V if m.ctrl => return None,
        k if m.ctrl && !m.shift => {
            let name = k.name();
            let b = match k {
                Key::Space => 0,
                Key::OpenBracket => 0x1b,
                Key::Backslash => 0x1c,
                Key::CloseBracket => 0x1d,
                Key::Slash => 0x1f,
                _ if name.len() == 1 && name.as_bytes()[0].is_ascii_alphabetic() => {
                    name.as_bytes()[0].to_ascii_lowercase() & 0x1f
                }
                _ => return None,
            };
            alt(vec![b])
        }
        _ => return None,
    })
}

/// Draw box-drawing and block-element characters as geometry so they tile without gaps.
fn draw_box_char(p: &egui::Painter, c: char, r: Rect, color: Color32) -> bool {
    // arms: left, right, up, down ; weight 1 = light, 2 = heavy/double
    let (arms, w): ([bool; 4], f32) = match c {
        '─' | '╌' | '┄' | '┈' => ([true, true, false, false], 1.0),
        '━' | '═' => ([true, true, false, false], 2.0),
        '│' | '╎' | '┆' | '┊' => ([false, false, true, true], 1.0),
        '┃' | '║' => ([false, false, true, true], 2.0),
        '┌' | '╭' => ([false, true, false, true], 1.0),
        '┐' | '╮' => ([true, false, false, true], 1.0),
        '└' | '╰' => ([false, true, true, false], 1.0),
        '┘' | '╯' => ([true, false, true, false], 1.0),
        '├' => ([false, true, true, true], 1.0),
        '┤' => ([true, false, true, true], 1.0),
        '┬' => ([true, true, false, true], 1.0),
        '┴' => ([true, true, true, false], 1.0),
        '┼' => ([true, true, true, true], 1.0),
        '┏' | '╔' => ([false, true, false, true], 2.0),
        '┓' | '╗' => ([true, false, false, true], 2.0),
        '┗' | '╚' => ([false, true, true, false], 2.0),
        '┛' | '╝' => ([true, false, true, false], 2.0),
        '┣' | '╠' => ([false, true, true, true], 2.0),
        '┫' | '╣' => ([true, false, true, true], 2.0),
        '┳' | '╦' => ([true, true, false, true], 2.0),
        '┻' | '╩' => ([true, true, true, false], 2.0),
        '╋' | '╬' => ([true, true, true, true], 2.0),
        '╴' => ([true, false, false, false], 1.0),
        '╶' => ([false, true, false, false], 1.0),
        '╵' => ([false, false, true, false], 1.0),
        '╷' => ([false, false, false, true], 1.0),
        _ => {
            let fill = |rect: Rect| p.rect_filled(rect, 0.0, color);
            let (x0, y0, x1, y1) = (r.left(), r.top(), r.right(), r.bottom());
            let (mx, my) = (r.center().x, r.center().y);
            match c {
                '█' => fill(r),
                '▀' => fill(Rect::from_min_max(r.min, egui::pos2(x1, my))),
                '▄' => fill(Rect::from_min_max(egui::pos2(x0, my), r.max)),
                '▌' => fill(Rect::from_min_max(r.min, egui::pos2(mx, y1))),
                '▐' => fill(Rect::from_min_max(egui::pos2(mx, y0), r.max)),
                '░' => p.rect_filled(r, 0.0, color.gamma_multiply(0.25)),
                '▒' => p.rect_filled(r, 0.0, color.gamma_multiply(0.5)),
                '▓' => p.rect_filled(r, 0.0, color.gamma_multiply(0.75)),
                '▁'..='▇' => {
                    let n = (c as u32 - '▁' as u32 + 1) as f32;
                    fill(Rect::from_min_max(egui::pos2(x0, y1 - r.height() * n / 8.0), r.max))
                }
                '▉'..='▏' => {
                    let n = (8 - (c as u32 - '▉' as u32 + 1)) as f32;
                    fill(Rect::from_min_max(r.min, egui::pos2(x0 + r.width() * n / 8.0, y1)))
                }
                _ => return false,
            };
            return true;
        }
    };
    let c0 = r.center();
    let t = w.max(1.0);
    let half = t / 2.0;
    let snap = |v: f32| v.round();
    let (cx, cy) = (snap(c0.x), snap(c0.y));
    if arms[0] {
        p.rect_filled(Rect::from_min_max(egui::pos2(r.left(), cy - half), egui::pos2(cx + half, cy + half)), 0.0, color);
    }
    if arms[1] {
        p.rect_filled(Rect::from_min_max(egui::pos2(cx - half, cy - half), egui::pos2(r.right(), cy + half)), 0.0, color);
    }
    if arms[2] {
        p.rect_filled(Rect::from_min_max(egui::pos2(cx - half, r.top()), egui::pos2(cx + half, cy + half)), 0.0, color);
    }
    if arms[3] {
        p.rect_filled(Rect::from_min_max(egui::pos2(cx - half, cy - half), egui::pos2(cx + half, r.bottom())), 0.0, color);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_keys() {
        let none = Modifiers::NONE;
        assert_eq!(encode_key(Key::ArrowUp, none, false).unwrap(), b"\x1b[A");
        assert_eq!(encode_key(Key::ArrowUp, none, true).unwrap(), b"\x1bOA");
        assert_eq!(encode_key(Key::ArrowLeft, Modifiers::CTRL, false).unwrap(), b"\x1b[1;5D");
        assert_eq!(encode_key(Key::D, Modifiers::CTRL, false).unwrap(), vec![4]);
        assert_eq!(encode_key(Key::F5, none, false).unwrap(), b"\x1b[15~");
        assert!(encode_key(Key::C, Modifiers::CTRL, false).is_none());
    }

    #[test]
    fn highlights_keywords_only_as_whole_words() {
        let mut hits = vec![];
        highlight_row("build OK, error: okay errors", |i, _| hits.push(i));
        // "OK" (6..8) and "error" (10..15) — not "okay" / "errors"
        assert_eq!(hits, vec![6, 7, 10, 11, 12, 13, 14]);
    }

    #[test]
    fn xterm_256_cube() {
        assert_eq!(indexed(16), Color32::from_rgb(0, 0, 0));
        assert_eq!(indexed(231), Color32::from_rgb(255, 255, 255));
        assert_eq!(indexed(232), Color32::from_rgb(8, 8, 8));
    }
}
