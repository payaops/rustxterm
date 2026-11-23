//! Built-in tools: port scanner, listening ports, text editor, HTTP server.

use crate::theme;
use egui::RichText;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ---------------------------------------------------------------- port scanner

pub struct PortScanner {
    pub open: bool,
    host: String,
    from: u16,
    to: u16,
    found: Arc<Mutex<Vec<u16>>>,
    done: Arc<AtomicUsize>,
    total: usize,
    stop: Arc<AtomicBool>,
}

impl Default for PortScanner {
    fn default() -> Self {
        Self {
            open: false,
            host: "127.0.0.1".into(),
            from: 1,
            to: 1024,
            found: Default::default(),
            done: Default::default(),
            total: 0,
            stop: Default::default(),
        }
    }
}

fn service(p: u16) -> &'static str {
    match p {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        110 => "pop3",
        139 => "netbios",
        143 => "imap",
        443 => "https",
        445 => "smb",
        631 => "ipp",
        993 => "imaps",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgres",
        5900..=5910 => "vnc",
        6379 => "redis",
        8080 | 8000 | 8888 => "http-alt",
        27017 => "mongodb",
        _ => "",
    }
}

impl PortScanner {
    fn start(&mut self, ctx: &egui::Context) {
        self.stop.store(true, Ordering::SeqCst);
        self.stop = Arc::new(AtomicBool::new(false));
        self.found = Default::default();
        self.done = Default::default();
        let ports: Vec<u16> = (self.from.min(self.to)..=self.to.max(self.from)).collect();
        self.total = ports.len();
        let ports = Arc::new(Mutex::new(ports));
        let host = self.host.clone();
        for _ in 0..64 {
            let (ports, found, done, stop, host, ctx) =
                (ports.clone(), self.found.clone(), self.done.clone(), self.stop.clone(), host.clone(), ctx.clone());
            std::thread::spawn(move || loop {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                let Some(p) = ports.lock().unwrap().pop() else { return };
                if let Some(addr) = (host.as_str(), p).to_socket_addrs().ok().and_then(|mut a| a.next()) {
                    if TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok() {
                        let mut f = found.lock().unwrap();
                        f.push(p);
                        f.sort();
                    }
                }
                done.fetch_add(1, Ordering::Relaxed);
                ctx.request_repaint();
            });
        }
    }

    pub fn window(&mut self, ctx: &egui::Context) {
        let mut open = self.open;
        egui::Window::new("🔎 Network scanner").open(&mut open).default_width(360.0).show(ctx, |ui| {
            egui::Grid::new("ps").num_columns(2).show(ui, |ui| {
                ui.label("Host");
                ui.text_edit_singleline(&mut self.host);
                ui.end_row();
                ui.label("Ports");
                ui.horizontal(|ui| {
                    ui.add(egui::DragValue::new(&mut self.from).range(1..=65535));
                    ui.label("to");
                    ui.add(egui::DragValue::new(&mut self.to).range(1..=65535));
                });
                ui.end_row();
            });
            ui.horizontal(|ui| {
                if ui.button("▶ Start scan").clicked() {
                    self.start(ctx);
                }
                if ui.button("⏹ Stop").clicked() {
                    self.stop.store(true, Ordering::SeqCst);
                }
            });
            let done = self.done.load(Ordering::Relaxed);
            if self.total > 0 {
                ui.add(egui::ProgressBar::new(done as f32 / self.total as f32).text(format!("{done} / {}", self.total)));
            }
            ui.separator();
            egui::ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                for p in self.found.lock().unwrap().iter() {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("●").color(theme::GREEN));
                        ui.monospace(format!("{p:>5}/tcp  open  {}", service(*p)));
                    });
                }
            });
        });
        self.open = open;
    }
}

// ---------------------------------------------------------------- listening ports

#[derive(Default)]
pub struct PortsView {
    pub open: bool,
    rows: Vec<Vec<String>>,
}

impl PortsView {
    pub fn refresh(&mut self) {
        let out = std::process::Command::new("ss").args(["-tulpnH"]).output();
        self.rows = match out {
            Ok(o) => String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(|l| {
                    let t: Vec<&str> = l.split_whitespace().collect();
                    let proc_ = t.get(6).map(|s| {
                        s.split('"').nth(1).unwrap_or(s).to_string()
                    });
                    vec![
                        t.first().unwrap_or(&"").to_string(),
                        t.get(1).unwrap_or(&"").to_string(),
                        t.get(4).unwrap_or(&"").to_string(),
                        t.get(5).unwrap_or(&"").to_string(),
                        proc_.unwrap_or_default(),
                    ]
                })
                .collect(),
            Err(e) => vec![vec![format!("ss failed: {e}")]],
        };
    }

    pub fn window(&mut self, ctx: &egui::Context) {
        let mut open = self.open;
        egui::Window::new("🔌 Network ports").open(&mut open).default_width(560.0).show(ctx, |ui| {
            if ui.button("🔄 Refresh").clicked() {
                self.refresh();
            }
            egui::ScrollArea::vertical().max_height(380.0).show(ui, |ui| {
                egui::Grid::new("ports").striped(true).num_columns(5).show(ui, |ui| {
                    for h in ["Proto", "State", "Local address", "Peer", "Process"] {
                        ui.label(RichText::new(h).strong().color(theme::ACCENT));
                    }
                    ui.end_row();
                    for r in &self.rows {
                        for c in r {
                            ui.monospace(c);
                        }
                        ui.end_row();
                    }
                });
            });
        });
        self.open = open;
    }
}

// ---------------------------------------------------------------- text editor

pub struct Editor {
    pub path: Option<PathBuf>,
    pub text: String,
    pub dirty: bool,
}

impl Editor {
    pub fn new() -> Self {
        Self { path: None, text: String::new(), dirty: false }
    }

    pub fn title(&self) -> String {
        let n = self.path.as_ref().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or("untitled".into());
        format!("📝 {n}{}", if self.dirty { " *" } else { "" })
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, font_size: f32) {
        ui.horizontal(|ui| {
            if ui.button("📂 Open").clicked() {
                if let Some(p) = rfd::FileDialog::new().pick_file() {
                    self.text = std::fs::read_to_string(&p).unwrap_or_default();
                    self.path = Some(p);
                    self.dirty = false;
                }
            }
            let save_as = ui.button("💾 Save as").clicked();
            if ui.button("💾 Save").clicked() || save_as || ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::S)) {
                if save_as || self.path.is_none() {
                    self.path = rfd::FileDialog::new().save_file().or(self.path.take());
                }
                if let Some(p) = &self.path {
                    if std::fs::write(p, &self.text).is_ok() {
                        self.dirty = false;
                    }
                }
            }
            ui.label(
                RichText::new(format!(
                    "{} lines · {} chars",
                    self.text.lines().count(),
                    self.text.chars().count()
                ))
                .small()
                .color(theme::TEXT_DIM),
            );
        });
        egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
            let r = ui.add(
                egui::TextEdit::multiline(&mut self.text)
                    .font(egui::FontId::monospace(font_size))
                    .code_editor()
                    .desired_width(f32::INFINITY)
                    .desired_rows(40),
            );
            if r.changed() {
                self.dirty = true;
            }
        });
    }
}

// ---------------------------------------------------------------- HTTP server

pub struct HttpServer {
    pub open: bool,
    port: u16,
    root: String,
    running: Option<Arc<AtomicBool>>,
    log: Arc<Mutex<Vec<String>>>,
    err: Option<String>,
    _rx: Option<Receiver<()>>,
}

impl Default for HttpServer {
    fn default() -> Self {
        Self {
            open: false,
            port: 8080,
            root: dirs::home_dir().map(|p| p.display().to_string()).unwrap_or("/".into()),
            running: None,
            log: Default::default(),
            err: None,
            _rx: None,
        }
    }
}

fn serve(mut s: TcpStream, root: PathBuf, log: Arc<Mutex<Vec<String>>>) {
    let mut line = String::new();
    let mut r = BufReader::new(s.try_clone().unwrap());
    if r.read_line(&mut line).is_err() {
        return;
    }
    let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
    let decoded = percent_decode(&path);
    let rel = decoded.trim_start_matches('/');
    let full = root.join(rel);
    let peer = s.peer_addr().map(|a| a.to_string()).unwrap_or_default();
    // refuse escaping the root
    let ok = full.canonicalize().map(|p| p.starts_with(root.canonicalize().unwrap_or(root.clone()))).unwrap_or(false);
    let (status, body, ctype): (&str, Vec<u8>, &str) = if !ok {
        ("404 Not Found", b"not found".to_vec(), "text/plain")
    } else if full.is_dir() {
        let mut html = format!("<html><body style='background:#1f2226;color:#ddd;font-family:sans-serif'><h3>Index of {decoded}</h3><ul>");
        if let Ok(rd) = std::fs::read_dir(&full) {
            let mut names: Vec<_> = rd.flatten().map(|e| (e.file_name().to_string_lossy().into_owned(), e.path().is_dir())).collect();
            names.sort();
            for (n, d) in names {
                let slash = if d { "/" } else { "" };
                let base = path.trim_end_matches('/');
                html += &format!("<li><a style='color:#6cb6ff' href='{base}/{n}{slash}'>{n}{slash}</a></li>");
            }
        }
        html += "</ul></body></html>";
        ("200 OK", html.into_bytes(), "text/html")
    } else {
        match std::fs::read(&full) {
            Ok(b) => ("200 OK", b, "application/octet-stream"),
            Err(_) => ("404 Not Found", b"not found".to_vec(), "text/plain"),
        }
    };
    log.lock().unwrap().push(format!("{peer}  GET {decoded}  {status}"));
    let _ = write!(s, "HTTP/1.0 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\r\n", body.len());
    let _ = s.write_all(&body);
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl HttpServer {
    pub fn is_running(&self) -> bool {
        self.running.as_ref().is_some_and(|r| r.load(Ordering::Relaxed))
    }

    fn start(&mut self) {
        match TcpListener::bind(("0.0.0.0", self.port)) {
            Ok(l) => {
                l.set_nonblocking(true).ok();
                let flag = Arc::new(AtomicBool::new(true));
                let f = flag.clone();
                let root = PathBuf::from(&self.root);
                let log = self.log.clone();
                let (_tx, rx) = channel::<()>();
                std::thread::spawn(move || {
                    while f.load(Ordering::Relaxed) {
                        match l.accept() {
                            Ok((s, _)) => {
                                s.set_nonblocking(false).ok();
                                let (root, log) = (root.clone(), log.clone());
                                std::thread::spawn(move || serve(s, root, log));
                            }
                            Err(_) => std::thread::sleep(Duration::from_millis(100)),
                        }
                    }
                });
                self._rx = Some(rx);
                self.running = Some(flag);
                self.err = None;
            }
            Err(e) => self.err = Some(e.to_string()),
        }
    }

    fn stop(&mut self) {
        if let Some(r) = self.running.take() {
            r.store(false, Ordering::Relaxed);
        }
    }

    pub fn window(&mut self, ctx: &egui::Context) {
        let mut open = self.open;
        egui::Window::new("🖧 Servers").open(&mut open).default_width(420.0).show(ctx, |ui| {
            ui.heading("HTTP file server");
            let running = self.is_running();
            ui.add_enabled_ui(!running, |ui| {
                egui::Grid::new("http").num_columns(2).show(ui, |ui| {
                    ui.label("Port");
                    ui.add(egui::DragValue::new(&mut self.port).range(1..=65535));
                    ui.end_row();
                    ui.label("Root folder");
                    ui.horizontal(|ui| {
                        ui.text_edit_singleline(&mut self.root);
                        if ui.button("…").clicked() {
                            if let Some(p) = rfd::FileDialog::new().pick_folder() {
                                self.root = p.display().to_string();
                            }
                        }
                    });
                    ui.end_row();
                });
            });
            ui.horizontal(|ui| {
                if running {
                    ui.label(RichText::new("● running").color(theme::GREEN));
                    if ui.button("⏹ Stop").clicked() {
                        self.stop();
                    }
                    ui.hyperlink(format!("http://localhost:{}/", self.port));
                } else {
                    ui.label(RichText::new("● stopped").color(theme::TEXT_DIM));
                    if ui.button("▶ Start").clicked() {
                        self.start();
                    }
                }
            });
            if let Some(e) = &self.err {
                ui.colored_label(theme::RED, e);
            }
            ui.separator();
            egui::ScrollArea::vertical().max_height(200.0).stick_to_bottom(true).show(ui, |ui| {
                for l in self.log.lock().unwrap().iter() {
                    ui.monospace(l);
                }
            });
        });
        self.open = open;
    }
}
