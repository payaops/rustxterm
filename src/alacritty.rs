//! Read the user's Alacritty configuration (colors, cursor, font, scrollback,
//! key bindings, shell, env, padding, opacity) so terminals look and behave
//! like Alacritty. Reloaded automatically when the file changes.

use egui::Color32;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;
use toml::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    Block,
    Underline,
    Beam,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Binding {
    /// Lower-cased key name, normalised (e.g. "enter", "a", "f5").
    pub key: String,
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
    pub chars: String,
}

#[derive(Clone, Debug, Default)]
pub struct Colors {
    pub foreground: Option<Color32>,
    pub background: Option<Color32>,
    pub cursor: Option<Color32>,
    pub cursor_text: Option<Color32>,
    pub selection_fg: Option<Color32>,
    pub selection_bg: Option<Color32>,
    pub normal: [Option<Color32>; 8],
    pub bright: [Option<Color32>; 8],
}

#[derive(Clone, Debug, Default)]
pub struct AlacrittyConfig {
    pub files: Vec<PathBuf>,
    pub colors: Colors,
    pub cursor_shape: Option<Shape>,
    pub cursor_blink: Option<bool>,
    pub blink_interval_ms: Option<u64>,
    /// Seconds of inactivity after which blinking stops; 0 = never.
    pub blink_timeout_s: Option<u64>,
    pub font_family: Option<String>,
    /// Font size in points (Alacritty units).
    pub font_size: Option<f32>,
    pub history: Option<usize>,
    pub bindings: Vec<Binding>,
    pub shell: Option<(String, Vec<String>)>,
    pub env: HashMap<String, String>,
    pub padding: Option<(f32, f32)>,
    pub opacity: Option<f32>,
    pub save_to_clipboard: Option<bool>,
}

/// Alacritty's own search order.
pub fn find_path() -> Option<PathBuf> {
    let xdg = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).or_else(|| dirs::home_dir().map(|h| h.join(".config")));
    let home = dirs::home_dir();
    [
        xdg.as_ref().map(|x| x.join("alacritty/alacritty.toml")),
        xdg.as_ref().map(|x| x.join("alacritty.toml")),
        home.as_ref().map(|h| h.join(".config/alacritty/alacritty.toml")),
        home.as_ref().map(|h| h.join(".alacritty.toml")),
    ]
    .into_iter()
    .flatten()
    .find(|p| p.is_file())
}

fn expand(p: &str, base: &Path) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        return dirs::home_dir().unwrap_or_default().join(rest);
    }
    let p = PathBuf::from(p);
    if p.is_relative() { base.parent().unwrap_or(Path::new("/")).join(p) } else { p }
}

fn merge(into: &mut Value, from: Value) {
    match (into, from) {
        (Value::Table(a), Value::Table(b)) => {
            for (k, v) in b {
                match a.get_mut(&k) {
                    Some(existing) => merge(existing, v),
                    None => {
                        a.insert(k, v);
                    }
                }
            }
        }
        (slot, v) => *slot = v,
    }
}

/// Load a file plus its imports (imports first, the file itself overrides them).
fn load_tree(path: &Path, depth: usize, files: &mut Vec<PathBuf>) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut own: Value = toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    files.push(path.to_path_buf());
    let imports: Vec<String> = own
        .get("general")
        .and_then(|g| g.get("import"))
        .or_else(|| own.get("import"))
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    let mut base = Value::Table(Default::default());
    if depth < 5 {
        for imp in imports {
            let p = expand(&imp, path);
            if p.is_file() {
                if let Ok(v) = load_tree(&p, depth + 1, files) {
                    merge(&mut base, v);
                }
            }
        }
    }
    if let Some(t) = own.as_table_mut() {
        t.remove("import");
    }
    merge(&mut base, own);
    Ok(base)
}

fn color(v: Option<&Value>) -> Option<Color32> {
    let s = v?.as_str()?.trim();
    let hex = s.strip_prefix('#').or_else(|| s.strip_prefix("0x")).or_else(|| s.strip_prefix("0X"))?;
    let n = u32::from_str_radix(hex, 16).ok()?;
    (hex.len() == 6).then(|| Color32::from_rgb((n >> 16) as u8, (n >> 8) as u8, n as u8))
}

fn get<'a>(v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(v, |acc, k| acc.get(*k))
}

fn num(v: Option<&Value>) -> Option<f64> {
    v.and_then(|x| x.as_float().or_else(|| x.as_integer().map(|i| i as f64)))
}

fn shape(s: &str) -> Option<Shape> {
    match s.to_ascii_lowercase().as_str() {
        "block" => Some(Shape::Block),
        "underline" => Some(Shape::Underline),
        "beam" => Some(Shape::Beam),
        _ => None,
    }
}

/// Normalise Alacritty / egui key names to one spelling.
pub fn norm_key(k: &str) -> String {
    let l = k.to_ascii_lowercase();
    match l.as_str() {
        "return" | "enter" => "enter".into(),
        "back" | "backspace" => "backspace".into(),
        "escape" | "esc" => "escape".into(),
        "arrowup" | "up" => "up".into(),
        "arrowdown" | "down" => "down".into(),
        "arrowleft" | "left" => "left".into(),
        "arrowright" | "right" => "right".into(),
        "pageup" | "prior" => "pageup".into(),
        "pagedown" | "next" => "pagedown".into(),
        "space" | " " => "space".into(),
        _ => l,
    }
}

pub fn parse(v: &Value, files: Vec<PathBuf>) -> AlacrittyConfig {
    let mut c = AlacrittyConfig { files, ..Default::default() };
    let col = |p: &[&str]| color(get(v, p));
    c.colors.foreground = col(&["colors", "primary", "foreground"]);
    c.colors.background = col(&["colors", "primary", "background"]);
    c.colors.cursor = col(&["colors", "cursor", "cursor"]);
    c.colors.cursor_text = col(&["colors", "cursor", "text"]);
    c.colors.selection_fg = col(&["colors", "selection", "text"]);
    c.colors.selection_bg = col(&["colors", "selection", "background"]);
    for (i, name) in ["black", "red", "green", "yellow", "blue", "magenta", "cyan", "white"].iter().enumerate() {
        c.colors.normal[i] = col(&["colors", "normal", name]);
        c.colors.bright[i] = col(&["colors", "bright", name]);
    }

    match get(v, &["cursor", "style"]) {
        Some(Value::String(s)) => c.cursor_shape = shape(s),
        Some(t @ Value::Table(_)) => {
            c.cursor_shape = t.get("shape").and_then(Value::as_str).and_then(shape);
            c.cursor_blink = t.get("blinking").and_then(Value::as_str).map(|b| matches!(b.to_ascii_lowercase().as_str(), "on" | "always"));
        }
        _ => {}
    }
    c.blink_interval_ms = num(get(v, &["cursor", "blink_interval"])).map(|n| n.max(10.0) as u64);
    c.blink_timeout_s = num(get(v, &["cursor", "blink_timeout"])).map(|n| n.max(0.0) as u64);

    c.font_family = get(v, &["font", "normal", "family"]).and_then(Value::as_str).map(str::to_string);
    c.font_size = num(get(v, &["font", "size"])).map(|n| n as f32).filter(|n| *n > 1.0);
    c.history = num(get(v, &["scrolling", "history"])).map(|n| n.clamp(0.0, 100_000.0) as usize);

    let shell = get(v, &["terminal", "shell"]).or_else(|| v.get("shell"));
    c.shell = match shell {
        Some(Value::String(s)) => Some((s.clone(), vec![])),
        Some(t @ Value::Table(_)) => t.get("program").and_then(Value::as_str).map(|p| {
            let args = t.get("args").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
            (p.to_string(), args)
        }),
        _ => None,
    };
    if let Some(Value::Table(env)) = v.get("env") {
        for (k, val) in env {
            if let Some(s) = val.as_str() {
                c.env.insert(k.clone(), s.to_string());
            }
        }
    }
    let (px, py) = (num(get(v, &["window", "padding", "x"])), num(get(v, &["window", "padding", "y"])));
    if px.is_some() || py.is_some() {
        c.padding = Some((px.unwrap_or(0.0) as f32, py.unwrap_or(0.0) as f32));
    }
    c.opacity = num(get(v, &["window", "opacity"])).map(|o| o.clamp(0.0, 1.0) as f32);
    c.save_to_clipboard = get(v, &["selection", "save_to_clipboard"]).and_then(Value::as_bool);

    let bindings = get(v, &["keyboard", "bindings"]).or_else(|| v.get("key_bindings"));
    for b in bindings.and_then(Value::as_array).into_iter().flatten() {
        let (Some(key), Some(chars)) = (b.get("key").and_then(Value::as_str), b.get("chars").and_then(Value::as_str)) else { continue };
        let mods = b.get("mods").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
        let has = |names: &[&str]| mods.split('|').map(str::trim).any(|m| names.contains(&m));
        c.bindings.push(Binding {
            key: norm_key(key),
            shift: has(&["shift"]),
            ctrl: has(&["control", "ctrl"]),
            alt: has(&["alt", "option"]),
            chars: chars.to_string(),
        });
    }
    c
}

pub fn load() -> Result<Option<AlacrittyConfig>, String> {
    let Some(path) = find_path() else { return Ok(None) };
    let mut files = vec![];
    let v = load_tree(&path, 0, &mut files)?;
    Ok(Some(parse(&v, files)))
}

// ------------------------------------------------------------------ shared, hot-reloaded state

struct State {
    cfg: Option<Arc<AlacrittyConfig>>,
    stamp: Vec<(PathBuf, Option<SystemTime>)>,
    error: Option<String>,
}

static STATE: RwLock<Option<State>> = RwLock::new(None);

fn stamps(files: &[PathBuf]) -> Vec<(PathBuf, Option<SystemTime>)> {
    files.iter().map(|f| (f.clone(), std::fs::metadata(f).and_then(|m| m.modified()).ok())).collect()
}

fn reload_now() -> bool {
    // (always reports a reload; callers only call it when something changed)
    let (cfg, error) = match load() {
        Ok(c) => (c.map(Arc::new), None),
        Err(e) => (None, Some(e)),
    };
    let files = cfg.as_ref().map(|c| c.files.clone()).unwrap_or_else(|| find_path().into_iter().collect());
    *STATE.write().unwrap() = Some(State { cfg, stamp: stamps(&files), error });
    true
}

/// Follows the "Use Alacritty config" setting.
pub static ENABLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// The config to apply right now: None when disabled or when there is no config file.
pub fn active() -> Option<Arc<AlacrittyConfig>> {
    if ENABLED.load(std::sync::atomic::Ordering::Relaxed) { current() } else { None }
}

/// The current configuration (None when there is no Alacritty config file).
pub fn current() -> Option<Arc<AlacrittyConfig>> {
    if STATE.read().unwrap().is_none() {
        reload_now();
    }
    STATE.read().unwrap().as_ref().and_then(|s| s.cfg.clone())
}

pub fn error() -> Option<String> {
    STATE.read().unwrap().as_ref().and_then(|s| s.error.clone())
}

/// Reload if any of the config files changed (or appeared). Returns true when reloaded.
pub fn poll_reload() -> bool {
    let stale = {
        let st = STATE.read().unwrap();
        match st.as_ref() {
            None => true,
            Some(s) => {
                let now_path = find_path();
                let known = s.stamp.first().map(|(p, _)| p.clone());
                now_path != known || stamps(&s.stamp.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>()) != s.stamp
            }
        }
    };
    stale && reload_now()
}

/// Resolve a font family to a font file with fontconfig.
pub fn font_file(family: &str) -> Option<PathBuf> {
    let out = std::process::Command::new("fc-match").args(["-f", "%{file}", &format!("{family}:style=Regular")]).output().ok()?;
    let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    p.is_file().then_some(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r##"
[colors.primary]
foreground = "#bdbdbd"
background = "#080808"
[colors.cursor]
text = "#080808"
cursor = "#9e9e9e"
[colors.selection]
text = "#080808"
background = "#b2ceee"
[colors.normal]
black = "#323437"
red = "0xff5454"
[colors.bright]
white = "#e4e4e4"
[cursor]
style = { shape = "Underline", blinking = "Always" }
blink_timeout = 0
[[keyboard.bindings]]
key = "Return"
mods = "Shift"
chars = "\u001B\r"
[window]
opacity = 0
padding = { x = 6, y = 4 }
[font]
size = 14
normal = { family = "JetBrains Mono" }
[scrolling]
history = 50000
[terminal.shell]
program = "/usr/bin/fish"
args = ["-l"]
[env]
TERM = "xterm-256color"
"##;

    #[test]
    fn parses_user_style_config() {
        let v: Value = toml::from_str(SAMPLE).unwrap();
        let c = parse(&v, vec![]);
        assert_eq!(c.colors.background, Some(Color32::from_rgb(8, 8, 8)));
        assert_eq!(c.colors.normal[1], Some(Color32::from_rgb(0xff, 0x54, 0x54)));
        assert_eq!(c.colors.bright[7], Some(Color32::from_rgb(0xe4, 0xe4, 0xe4)));
        assert_eq!(c.colors.selection_bg, Some(Color32::from_rgb(0xb2, 0xce, 0xee)));
        assert_eq!((c.cursor_shape, c.cursor_blink, c.blink_timeout_s), (Some(Shape::Underline), Some(true), Some(0)));
        assert_eq!(c.bindings, vec![Binding { key: "enter".into(), shift: true, ctrl: false, alt: false, chars: "\u{1b}\r".into() }]);
        assert_eq!((c.opacity, c.padding), (Some(0.0), Some((6.0, 4.0))));
        assert_eq!((c.font_size, c.font_family.as_deref(), c.history), (Some(14.0), Some("JetBrains Mono"), Some(50000)));
        assert_eq!(c.shell, Some(("/usr/bin/fish".into(), vec!["-l".into()])));
        assert_eq!(c.env.get("TERM").map(String::as_str), Some("xterm-256color"));
    }

    #[test]
    fn imports_are_merged_and_overridden() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("alac-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("theme.toml"), "[colors.primary]\nbackground = \"#111111\"\nforeground = \"#222222\"\n").unwrap();
        std::fs::write(dir.join("main.toml"), "[general]\nimport = [\"theme.toml\"]\n[colors.primary]\nbackground = \"#333333\"\n").unwrap();
        let mut files = vec![];
        let v = load_tree(&dir.join("main.toml"), 0, &mut files).unwrap();
        let c = parse(&v, files);
        assert_eq!(c.colors.background, Some(Color32::from_rgb(0x33, 0x33, 0x33)), "main file wins");
        assert_eq!(c.colors.foreground, Some(Color32::from_rgb(0x22, 0x22, 0x22)), "import supplies the rest");
        assert_eq!(c.files.len(), 2);
        let _ = std::fs::remove_dir_all(dir);
    }
}
