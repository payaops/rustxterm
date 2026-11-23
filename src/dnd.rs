//! File drag and drop with other applications.
//! winit has no drag and drop on Wayland, so a worker thread runs its own `wl_data_device`
//! on the window's connection (the way smithay-clipboard does for the clipboard). On X11
//! egui's `dropped_files` already work; dragging out is Wayland only.

use raw_window_handle::{HasDisplayHandle, HasWindowHandle, RawDisplayHandle, RawWindowHandle};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use wayland_backend::client::{Backend, ObjectId};
use wayland_client::globals::{registry_queue_init, GlobalListContents};
use wayland_client::protocol::wl_data_device::{self, WlDataDevice};
use wayland_client::protocol::wl_data_device_manager::{DndAction, WlDataDeviceManager};
use wayland_client::protocol::wl_data_offer::{self, WlDataOffer};
use wayland_client::protocol::wl_data_source::{self, WlDataSource};
use wayland_client::protocol::wl_pointer::{self, WlPointer};
use wayland_client::protocol::wl_registry::WlRegistry;
use wayland_client::protocol::wl_seat::{self, WlSeat};
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_client::{event_created_child, Connection, Dispatch, Proxy, QueueHandle, WEnum};

const URI_LIST: &str = "text/uri-list";
/// What GTK file managers paste from; they ignore plain URI lists on the clipboard.
const GNOME_FILES: &str = "x-special/gnome-copied-files";

/// Files dropped on the window; `pos` is in egui points, `None` on X11 (which has no position).
pub struct FileDrop {
    pub pos: Option<egui::Pos2>,
    pub paths: Vec<PathBuf>,
}

/// Fetches the dragged files when the receiving application asks for them.
pub type Provider = Box<dyn Fn() -> Vec<PathBuf> + Send + Sync>;

#[derive(Default)]
struct Shared {
    /// Surface position of a drag over the window.
    hover: Option<(f64, f64)>,
    drops: Vec<((f64, f64), Vec<PathBuf>)>,
    dragging_out: bool,
    press_serial: Option<u32>,
}

struct Outgoing {
    conn: Connection,
    qh: QueueHandle<Worker>,
    manager: WlDataDeviceManager,
    device: WlDataDevice,
    surface: WlSurface,
}

#[derive(Default)]
pub struct Dnd {
    shared: Arc<Mutex<Shared>>,
    outgoing: Option<Outgoing>,
    release_pointer: bool,
}

impl Dnd {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let shared = Arc::new(Mutex::new(Shared::default()));
        let outgoing = start(cc, &shared);
        Self { shared, outgoing, release_pointer: false }
    }

    /// Where an outside drag is hovering, or the window itself on X11.
    pub fn hover(&self, ctx: &egui::Context) -> Option<Option<egui::Pos2>> {
        let hover = self.shared.lock().unwrap().hover;
        if let Some((x, y)) = hover {
            return Some(Some(egui::pos2(x as f32, y as f32) / ctx.zoom_factor()));
        }
        ctx.input(|i| !i.raw.hovered_files.is_empty()).then_some(None)
    }

    pub fn take_drops(&self, ctx: &egui::Context) -> Vec<FileDrop> {
        let native = std::mem::take(&mut self.shared.lock().unwrap().drops);
        let mut drops: Vec<FileDrop> = native
            .into_iter()
            .map(|((x, y), paths)| FileDrop { pos: Some(egui::pos2(x as f32, y as f32) / ctx.zoom_factor()), paths })
            .collect();
        let x11: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
        if !x11.is_empty() {
            drops.push(FileDrop { pos: None, paths: x11 });
        }
        drops
    }

    pub fn can_drag_out(&self) -> bool {
        self.outgoing.is_some()
    }

    /// Hands an in-progress mouse drag over to the compositor.
    pub fn drag_out(&mut self, provider: Provider) -> bool {
        let Some(o) = &self.outgoing else { return false };
        let mut shared = self.shared.lock().unwrap();
        let Some(serial) = shared.press_serial else { return false };
        shared.dragging_out = true;
        let source = o.manager.create_data_source(&o.qh, Source { provider, uris: OnceLock::new() });
        source.offer(URI_LIST.into());
        source.set_actions(DndAction::Copy);
        o.device.start_drag(Some(&source), &o.surface, None, serial);
        self.release_pointer = o.conn.flush().is_ok();
        self.release_pointer
    }

    /// Puts files on the clipboard; nothing is fetched until something pastes them.
    pub fn copy_out(&self, provider: Provider) -> bool {
        let Some(o) = &self.outgoing else { return false };
        let Some(serial) = self.shared.lock().unwrap().press_serial else { return false };
        let source = o.manager.create_data_source(&o.qh, Source { provider, uris: OnceLock::new() });
        source.offer(URI_LIST.into());
        source.offer(GNOME_FILES.into());
        o.device.set_selection(Some(&source), serial);
        o.conn.flush().is_ok()
    }

    /// The compositor keeps the button release once it owns the drag, so egui must be told.
    pub fn fix_input(&mut self, raw: &mut egui::RawInput) {
        if std::mem::take(&mut self.release_pointer) {
            raw.events.push(egui::Event::PointerGone);
            let pos = egui::Pos2::new(-1.0, -1.0);
            raw.events.push(egui::Event::PointerButton { pos, button: egui::PointerButton::Primary, pressed: false, modifiers: Default::default() });
        }
    }
}

/// Text drawn next to the pointer while something is dragged inside the window.
pub fn ghost(ctx: &egui::Context, text: &str) {
    ctx.set_cursor_icon(egui::CursorIcon::Grabbing);
    let Some(p) = ctx.pointer_latest_pos() else { return };
    egui::Area::new("drag_ghost".into()).order(egui::Order::Tooltip).interactable(false).fixed_pos(p + egui::vec2(14.0, 10.0)).show(ctx, |ui| {
        egui::Frame::popup(ui.style()).show(ui, |ui| {
            ui.add(egui::Label::new(text).extend());
        });
    });
}

/// Banner saying where the outside drag will land.
pub fn hint(ctx: &egui::Context, text: &str) {
    let width = ctx.screen_rect().width() - 40.0;
    egui::Area::new("drop_hint".into()).order(egui::Order::Tooltip).interactable(false).anchor(egui::Align2::CENTER_TOP, egui::vec2(0.0, 40.0)).show(ctx, |ui| {
        ui.set_max_width(width);
        egui::Frame::popup(ui.style()).show(ui, |ui| {
            ui.add(egui::Label::new(egui::RichText::new(format!("⬆ {text}")).strong()).truncate());
        });
    });
}

/// Directory that dragged-out files wait in until the receiving application has copied them.
pub fn drag_out_dir() -> PathBuf {
    dirs::cache_dir().unwrap_or_else(std::env::temp_dir).join("rustxterm").join("dragout")
}

/// Removes dragged-out files left by earlier runs.
pub fn clean_drag_out_dir() {
    let day = std::time::Duration::from_secs(24 * 3600);
    let Ok(dirs) = std::fs::read_dir(drag_out_dir()) else { return };
    for d in dirs.flatten() {
        let old = d.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|age| age > day);
        if old {
            let _ = std::fs::remove_dir_all(d.path());
        }
    }
}

/// Paths from a `text/uri-list` payload; anything but local files is skipped.
fn parse_uri_list(text: &str) -> Vec<PathBuf> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.strip_prefix("file://"))
        .filter_map(|rest| {
            // file:///path or file://host/path
            let path = &rest[rest.find('/')?..];
            Some(PathBuf::from(OsString::from_vec(percent_decode(path))))
        })
        .collect()
}

fn percent_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = (b[i] == b'%').then(|| b.get(i + 1..i + 3)).flatten().and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok());
        match hex {
            Some(v) => {
                out.push(v);
                i += 3;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    out
}

fn file_uri(path: &std::path::Path) -> String {
    let mut uri = String::from("file://");
    for &c in path.as_os_str().as_bytes() {
        if c.is_ascii_alphanumeric() || b"/-_.~".contains(&c) {
            uri.push(c as char);
        } else {
            uri.push_str(&format!("%{c:02X}"));
        }
    }
    uri
}

// ---------------------------------------------------------------- wayland worker

fn start(cc: &eframe::CreationContext<'_>, shared: &Arc<Mutex<Shared>>) -> Option<Outgoing> {
    let RawDisplayHandle::Wayland(display) = cc.display_handle().ok()?.as_raw() else { return None };
    let RawWindowHandle::Wayland(window) = cc.window_handle().ok()?.as_raw() else { return None };
    // Safety: eframe keeps the display and the window alive until the process exits.
    let conn = Connection::from_backend(unsafe { Backend::from_foreign_display(display.display.as_ptr().cast()) });
    let surface_id = unsafe { ObjectId::from_ptr(WlSurface::interface(), window.surface.as_ptr().cast()) }.ok()?;
    let surface = WlSurface::from_id(&conn, surface_id).ok()?;

    let (globals, mut queue) = registry_queue_init::<Worker>(&conn).ok()?;
    let qh = queue.handle();
    let manager: WlDataDeviceManager = globals.bind(&qh, 3..=3, ()).ok()?;
    let seat: WlSeat = globals.bind(&qh, 3..=5, ()).ok()?;
    let device = manager.get_data_device(&seat, &qh, ());

    let mut worker = Worker { conn: conn.clone(), ctx: cc.egui_ctx.clone(), shared: shared.clone(), offer: None, pointer: None };
    let outgoing = Outgoing { conn, qh, manager, device, surface };
    std::thread::Builder::new()
        .name("wayland-dnd".into())
        .spawn(move || while queue.blocking_dispatch(&mut worker).is_ok() {})
        .ok()?;
    Some(outgoing)
}

struct Worker {
    conn: Connection,
    ctx: egui::Context,
    shared: Arc<Mutex<Shared>>,
    offer: Option<WlDataOffer>,
    pointer: Option<WlPointer>,
}

impl Worker {
    fn set_hover(&self, hover: Option<(f64, f64)>) {
        self.shared.lock().unwrap().hover = hover;
        self.ctx.request_repaint();
    }

    /// Reads the file list on its own thread: the source may need this queue to keep moving.
    fn receive(&self, offer: WlDataOffer, pos: (f64, f64)) {
        let Ok((mut reader, writer)) = std::io::pipe() else {
            offer.destroy();
            return;
        };
        offer.receive(URI_LIST.into(), writer.as_fd());
        drop(writer);
        let _ = self.conn.flush();
        let (conn, ctx, shared) = (self.conn.clone(), self.ctx.clone(), self.shared.clone());
        std::thread::spawn(move || {
            let mut text = String::new();
            let read = reader.read_to_string(&mut text);
            offer.finish();
            offer.destroy();
            let _ = conn.flush();
            let paths = parse_uri_list(&text);
            if read.is_ok() && !paths.is_empty() {
                shared.lock().unwrap().drops.push((pos, paths));
                ctx.request_repaint();
            }
        });
    }
}

impl Dispatch<WlDataDevice, ()> for Worker {
    fn event(me: &mut Self, _: &WlDataDevice, event: wl_data_device::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {
        match event {
            wl_data_device::Event::Enter { serial, x, y, id, .. } => {
                let Some(offer) = id else { return };
                let files = offer.data::<Mutex<Vec<String>>>().is_some_and(|m| m.lock().unwrap().iter().any(|t| t == URI_LIST));
                // Our own drag passing back over the window must not start an upload.
                if files && !me.shared.lock().unwrap().dragging_out {
                    offer.accept(serial, Some(URI_LIST.into()));
                    offer.set_actions(DndAction::Copy, DndAction::Copy);
                    me.set_hover(Some((x, y)));
                }
                me.offer = Some(offer);
            }
            wl_data_device::Event::Motion { x, y, .. } => {
                let hovering = me.shared.lock().unwrap().hover.is_some();
                if hovering {
                    me.set_hover(Some((x, y)));
                }
            }
            wl_data_device::Event::Leave => {
                if let Some(offer) = me.offer.take() {
                    offer.destroy();
                }
                me.set_hover(None);
            }
            wl_data_device::Event::Drop => {
                let pos = me.shared.lock().unwrap().hover;
                match (me.offer.take(), pos) {
                    (Some(offer), Some(pos)) => me.receive(offer, pos),
                    (Some(offer), None) => offer.destroy(),
                    _ => {}
                }
                me.set_hover(None);
            }
            // Clipboard offers belong to the clipboard worker.
            wl_data_device::Event::Selection { id: Some(offer) } => offer.destroy(),
            _ => {}
        }
    }

    event_created_child!(Worker, WlDataDevice, [
        wl_data_device::EVT_DATA_OFFER_OPCODE => (WlDataOffer, Mutex::new(Vec::new())),
    ]);
}

impl Dispatch<WlDataOffer, Mutex<Vec<String>>> for Worker {
    fn event(_: &mut Self, _: &WlDataOffer, event: wl_data_offer::Event, types: &Mutex<Vec<String>>, _: &Connection, _: &QueueHandle<Self>) {
        if let wl_data_offer::Event::Offer { mime_type } = event {
            types.lock().unwrap().push(mime_type);
        }
    }
}

/// An outgoing drag; the file is only fetched if something asks for it.
struct Source {
    provider: Provider,
    uris: OnceLock<String>,
}

impl Dispatch<WlDataSource, Source> for Worker {
    fn event(me: &mut Self, source: &WlDataSource, event: wl_data_source::Event, _: &Source, _: &Connection, _: &QueueHandle<Self>) {
        match event {
            wl_data_source::Event::Send { mime_type, fd } => {
                let source = source.clone();
                std::thread::spawn(move || write_uri(&source, &mime_type, fd));
            }
            wl_data_source::Event::Cancelled | wl_data_source::Event::DndFinished => {
                me.shared.lock().unwrap().dragging_out = false;
                source.destroy();
            }
            _ => {}
        }
    }
}

/// Blocks the receiver until the download is done, which is how it knows the file is there.
fn write_uri(source: &WlDataSource, mime_type: &str, fd: OwnedFd) {
    let Some(data) = source.data::<Source>() else { return };
    let uris = data.uris.get_or_init(|| (data.provider)().iter().map(|p| file_uri(p) + "\r\n").collect());
    let text = if mime_type == GNOME_FILES { format!("copy\n{}", uris.trim_end().replace("\r\n", "\n")) } else { uris.clone() };
    let _ = std::fs::File::from(fd).write_all(text.as_bytes());
}

impl Dispatch<WlSeat, ()> for Worker {
    fn event(me: &mut Self, seat: &WlSeat, event: wl_seat::Event, _: &(), _: &Connection, qh: &QueueHandle<Self>) {
        if let wl_seat::Event::Capabilities { capabilities: WEnum::Value(caps) } = event {
            let has_pointer = caps.contains(wl_seat::Capability::Pointer);
            if has_pointer && me.pointer.is_none() {
                me.pointer = Some(seat.get_pointer(qh, ()));
            } else if !has_pointer {
                if let Some(p) = me.pointer.take() {
                    p.release();
                }
            }
        }
    }
}

impl Dispatch<WlPointer, ()> for Worker {
    fn event(me: &mut Self, _: &WlPointer, event: wl_pointer::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {
        if let wl_pointer::Event::Button { serial, state: WEnum::Value(wl_pointer::ButtonState::Pressed), .. } = event {
            me.shared.lock().unwrap().press_serial = Some(serial);
        }
    }
}

impl Dispatch<WlDataDeviceManager, ()> for Worker {
    fn event(_: &mut Self, _: &WlDataDeviceManager, _: <WlDataDeviceManager as Proxy>::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {}
}

impl Dispatch<WlRegistry, GlobalListContents> for Worker {
    fn event(_: &mut Self, _: &WlRegistry, _: <WlRegistry as Proxy>::Event, _: &GlobalListContents, _: &Connection, _: &QueueHandle<Self>) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_uri_lists() {
        let list = "# comment\r\nfile:///home/u/a%20b.txt\r\nfile://host/etc/hosts\r\nhttps://example.com/x\r\n\r\n";
        assert_eq!(parse_uri_list(list), [PathBuf::from("/home/u/a b.txt"), PathBuf::from("/etc/hosts")]);
    }

    #[test]
    fn keeps_odd_percent_signs_and_utf8() {
        assert_eq!(parse_uri_list("file:///t/100%.txt"), [PathBuf::from("/t/100%.txt")]);
        assert_eq!(parse_uri_list("file:///t/%D9%81.txt"), [PathBuf::from("/t/ف.txt")]);
    }

    #[test]
    fn file_uris_round_trip() {
        let p = PathBuf::from("/tmp/it's a #1 [x]/ف.txt");
        assert_eq!(parse_uri_list(&file_uri(&p)), [p]);
    }
}
