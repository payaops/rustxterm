mod alacritty;
mod app;
mod charts;
mod config;
mod dnd;
mod geoip;
mod keys;
mod mcp;
mod mobaconf;
mod mobarust;
mod passwords;
mod proxy;
mod session;
mod sftp;
mod terminal;
mod theme;
mod tools;
mod vault;
mod xray;

/// Add system fonts as fallbacks so box-drawing, CJK and powerline glyphs render.
/// `primary_mono`: font file to use first for terminals (Alacritty's `font.normal.family`).
pub fn install_fonts(ctx: &egui::Context, primary_mono: Option<&std::path::Path>) {
    let mut fonts = egui::FontDefinitions::default();
    if let Some(bytes) = primary_mono.and_then(|p| std::fs::read(p).ok()) {
        fonts.font_data.insert("alacritty".into(), egui::FontData::from_owned(bytes).into());
        fonts.families.entry(egui::FontFamily::Monospace).or_default().insert(0, "alacritty".into());
    }
    let candidates = [
        ("mono", "/usr/share/fonts/TTF/DejaVuSansMono.ttf", true),
        ("mono", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", true),
        ("mono2", "/usr/share/fonts/noto/NotoSansMono-Regular.ttf", true),
        ("sym", "/usr/share/fonts/noto/NotoSansSymbols2-Regular.ttf", false),
        ("cjk", "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc", false),
    ];
    for (name, path, mono) in candidates {
        if fonts.font_data.contains_key(name) {
            continue;
        }
        if let Ok(bytes) = std::fs::read(path) {
            fonts.font_data.insert(name.into(), egui::FontData::from_owned(bytes).into());
            let fam = fonts.families.entry(egui::FontFamily::Monospace).or_default();
            fam.push(name.into());
            if !mono {
                fonts.families.entry(egui::FontFamily::Proportional).or_default().push(name.into());
            }
        }
    }
    ctx.set_fonts(fonts);
}

fn import_mobaconf_cli(path: &str, dry_run: bool, no_passwords: bool) -> Result<(), String> {
    let file = std::path::Path::new(path);
    // A whole-file encrypted export needs the master password up front; remember it for the passwords.
    let mut master: Option<String> = None;
    let ini = match mobaconf::read(file, None) {
        Ok(ini) => ini,
        Err(mobaconf::ReadError::NeedMaster) => {
            let mut tries = 0;
            loop {
                let m = mobaconf::read_secret_tty("This export is encrypted. MobaXterm master password: ")
                    .filter(|m| !m.is_empty())
                    .ok_or("the export is encrypted; a master password is required")?;
                match mobaconf::read(file, Some(&m)) {
                    Ok(ini) => {
                        master = Some(m);
                        break ini;
                    }
                    Err(mobaconf::ReadError::WrongMaster) if tries < 2 => {
                        tries += 1;
                        eprintln!("wrong master password — try again");
                    }
                    Err(e) => return Err(e.to_string()),
                }
            }
        }
        Err(e) => return Err(e.to_string()),
    };
    let mut imported = mobaconf::convert(&ini);
    let stored = mobaconf::stored_passwords(&ini).len();
    println!("MobaXterm configuration: {path}");
    for l in mobarust::describe(&imported) {
        println!("  {l}");
    }
    for t in &imported.tunnels {
        println!("  tunnel  {:<28} {:?} {}{}", t.name, t.kind, t.local_port, if t.autostart { " (autostart)" } else { "" });
    }
    for s in &imported.skipped {
        println!("  skipped {s}");
    }
    for n in &imported.notes {
        println!("  note: {n}");
    }
    println!("  {stored} stored password(s){}", if stored > 0 { " — encrypted with your MobaXterm master password" } else { "" });
    if dry_run {
        println!("(dry run — nothing changed)");
        return Ok(());
    }
    let mut vault = vault::Vault::load();
    if stored > 0 && !no_passwords {
        if vault.is_locked() {
            return Err("your RustXterm vault has a master password — import from the app instead, or add --no-passwords".into());
        }
        let mut attempts = 0;
        loop {
            if let Some(m) = &master {
                imported.secrets = mobaconf::decrypt_passwords(&ini, m, &imported.sessions)?;
                break;
            }
            let Some(master) = mobaconf::read_secret_tty("MobaXterm master password (empty = skip passwords): ") else {
                println!("No terminal to ask for the master password; importing without passwords.");
                break;
            };
            if master.is_empty() {
                println!("Skipping passwords.");
                break;
            }
            match mobaconf::decrypt_passwords(&ini, &master, &imported.sessions) {
                Ok(secrets) => {
                    imported.secrets = secrets;
                    break;
                }
                Err(e) if attempts < 2 => {
                    attempts += 1;
                    eprintln!("{e} — try again");
                }
                Err(e) => return Err(e),
            }
        }
    }
    let mut cfg = config::Config::load();
    let sum = mobarust::apply(imported, &mut cfg, &mut vault)?;
    println!(
        "Imported: {} new session(s), {} matched existing sessions, {} updated, {} tunnel(s), {} password(s) into the vault.",
        sum.added, sum.merged, sum.updated, sum.tunnels, sum.secrets
    );
    Ok(())
}

fn import_mobarust_cli(dry_run: bool) -> Result<(), String> {
    let path = mobarust::store_path();
    let data = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let pass = mobarust::keyring_passphrase()?;
    let imported = mobarust::convert(&mobarust::decrypt(&data, &pass)?);
    println!("MobaRust store: {}", path.display());
    for l in mobarust::describe(&imported) {
        println!("  {l}");
    }
    for t in &imported.tunnels {
        println!("  tunnel  {:<28} {:?} {}{}", t.name, t.kind, t.local_port, if t.autostart { " (autostart)" } else { "" });
    }
    for s in &imported.skipped {
        println!("  skipped {s}");
    }
    for n in &imported.notes {
        println!("  note: {n}");
    }
    if dry_run {
        println!("(dry run — nothing changed)");
        return Ok(());
    }
    let mut cfg = config::Config::load();
    let mut vault = vault::Vault::load();
    if vault.is_locked() {
        return Err("your RustXterm vault has a master password — import from the app instead (Sessions → Import from MobaRust)".into());
    }
    let sum = mobarust::apply(imported, &mut cfg, &mut vault)?;
    println!(
        "Imported: {} new session(s), {} updated, {} tunnel(s), {} password(s)/passphrase(s) into the vault.",
        sum.added, sum.updated, sum.tunnels, sum.secrets
    );
    Ok(())
}

const USAGE: &str = "\
Usage: rustxterm [OPTIONS]

Options:
  --bookmark <NAME>   Open the saved session with this name
  --session-id <ID>   Open the saved session with this id
  --local             Open a local terminal tab
  --new-session       Open the new-session dialog
  --keys              Open the SSH keys & agent manager
  --passwords         Open the password manager
  --import-mobaconf <FILE> [--dry-run] [--no-passwords]
                      Import a MobaXterm settings export (.mobaconf) or
                      MobaXterm.ini; asks for the MobaXterm master password
  --import-mobarust [--dry-run]
                      Import MobaRust profiles (passwords go to the vault);
                      --dry-run only lists what would be imported
  --mcp               Run as an MCP server over stdio, for AI clients
  -h, --help          Show this help
  -V, --version       Show the version";

fn main() -> eframe::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--proxy-connect") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(proxy::run(&args));
    }
    mcp::askpass_if_requested();
    match std::env::args().nth(1).as_deref() {
        Some("--mcp") => {
            mcp::serve();
            return Ok(());
        }
        Some("-h" | "--help") => {
            println!("{} {}\n\n{USAGE}", app::APP_NAME, env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Some("--import-mobaconf") => {
            let args: Vec<String> = std::env::args().collect();
            let Some(file) = args.get(2).filter(|a| !a.starts_with("--")) else {
                eprintln!("usage: rustxterm --import-mobaconf <file.mobaconf|MobaXterm.ini> [--dry-run] [--no-passwords]");
                std::process::exit(2);
            };
            let flag = |f: &str| args.iter().any(|a| a == f);
            std::process::exit(match import_mobaconf_cli(file, flag("--dry-run"), flag("--no-passwords")) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            });
        }
        Some("--import-mobarust") => {
            let dry = std::env::args().any(|a| a == "--dry-run");
            std::process::exit(match import_mobarust_cli(dry) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            });
        }
        Some("-V" | "--version") => {
            println!("rustxterm {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        _ => {}
    }
    // SSH_ASKPASS helper mode: ssh-add runs us (with the prompt as argument) to
    // obtain a key passphrase. RUSTXTERM_ASKPASS is only set for that child.
    if let Some(p) = std::env::var_os("RUSTXTERM_ASKPASS") {
        // Answer only once per ssh-add run: on a wrong passphrase ssh-add would
        // otherwise keep asking forever. A second call fails, which makes it give up.
        if let Some(marker) = std::env::var_os("RUSTXTERM_ASKPASS_ONCE") {
            if std::fs::OpenOptions::new().write(true).create_new(true).open(&marker).is_err() {
                std::process::exit(1);
            }
        }
        println!("{}", p.to_string_lossy());
        std::process::exit(0);
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(app::APP_NAME)
            .with_app_id("rustxterm")
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([640.0, 400.0])
            // lets Alacritty's `window.opacity` show the desktop behind terminals
            .with_transparent(true),
        ..Default::default()
    };
    eframe::run_native(app::APP_NAME, options, Box::new(|cc| Ok(Box::new(app::App::new(cc)))))
}
