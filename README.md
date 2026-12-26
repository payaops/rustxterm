# RustXterm

A dark-themed, MobaXterm-style terminal workspace for Linux, written in Rust
(egui + alacritty_terminal). The feature set and dialog layouts were modelled on
MobaXterm Portable 26.5 (its Delphi form resources were decoded with REA).

## Features

- **Tabbed terminals**: full xterm-256color/truecolor emulation, scrollback, selection
  (copy on select), bracketed paste, mouse reporting (htop/vim/mc), and keyword
  highlighting (OK / warning / error), like MobaXterm's "standard keywords" mode.
- **Sessions**: SSH, Telnet, Rsh, Mosh, SFTP, FTP, Serial (picocom, minicom or screen), local shell, plus
  RDP (FreeRDP 2/3, in a tab so password prompts work), VNC (vncviewer or gvncviewer), XDMCP (Xephyr), file and browser launchers. You can
  save them in folders, or type `user@host:port` in the search bar.
- **SSH extras**: the SFTP side browser (browse, download, upload, mkdir, rename, delete,
  cd terminal here) and the remote-monitoring bar (load, RAM, disk, uptime) both reuse
  the SSH connection through an OpenSSH ControlMaster socket, so there's no second login.
- **Home tab**: typing goes straight into the same filter / quick-connect bar as the sidebar.
- **SFTP selection**: Ctrl+click and Shift+click select several rows; download, delete,
  moving and dragging out all act on the whole selection, folders included. Right-click →
  Copy pastes files into other apps (Wayland), fetching them only when pasted. Transfers
  show a progress bar with speed and time left.
- **Session selection**: Ctrl+click and Shift+click work in the session list too, for
  connecting to, moving or deleting several sessions at once.
- **Drag and drop**: drag files from a file manager onto an SSH tab to upload them (onto a
  folder row to upload into that folder); onto a terminal without a file browser to paste
  their paths; SFTP rows onto a folder to move them, or out of the window to copy them to
  another application (Wayland). Session rows reorder, move between folders, or open when
  dropped on the terminal area.
- **Password management** (like MobaXterm's): RustXterm notices login prompts (SSH,
  Telnet, FTP, RDP, `ssh-copy-id`, …), fills in stored passwords and key passphrases,
  and offers to save the ones you type (Always / Never / Ask). It only does this during
  login, never for `sudo` or later prompts. Secrets are encrypted with AES-256-GCM, using
  either an optional **master password** (Argon2id) or a local key file (0600). There
  are named **credentials** that sessions can use, a show/export option that asks for
  the master password first, and copy username/server/password.
- **SSH keys & agent** (MobaKeyGen/MobAgent): list `~/.ssh` keys; generate Ed25519,
  RSA or ECDSA keys with a passphrase; change or remove a passphrase; copy the public
  key or install it with `ssh-copy-id`; and load or unload keys in the agent. If none
  is running, RustXterm starts a private agent that exits with it. Sessions can
  forward the agent (`-A`).
- **Proxies**: SSH and SFTP sessions can go through a SOCKS4, SOCKS5 or HTTP CONNECT
  proxy, with a user name and password (kept in the password vault). The toolbar
  **Proxy** button turns a shared proxy on or off for servers in Iran only: a server
  whose address (or resolved name) is in Iran's address space, from RIPE NCC's
  delegation list in `assets/iran-ip.txt`. While it is on, that one proxy is used
  for all of them, replacing any proxy set on a session. Right-click it to configure.
  Besides SOCKS and HTTP proxies it takes a `vless://` link (TCP, WebSocket, gRPC,
  HTTPUpgrade or XHTTP; TLS, REALITY or none, including VLESS encryption): RustXterm runs
  [Xray](https://github.com/XTLS/Xray-core) (`pacman -S xray`) with a local SOCKS port for
  it, and stops it on exit. The link is kept in the password vault.
- **Split view** (2 / 4 terminals) and **MultiExec** (type into every terminal at once).
- **SSH tunnels**: local, remote, and dynamic SOCKS forwarding, with optional autostart.
- **Macros**: you can write them by hand, or record keystrokes and replay them.
- **Tools**: network port scanner, listening ports (`ss`), text editor, and an HTTP file server.
- Six dark color schemes, configurable font size, cursor, and scrollback.

## AI access (MCP)

`rustxterm --mcp` is an MCP server over stdio. It lets Claude Code, ZCode and other
MCP clients use your saved sessions without ever receiving a password:

| Tool | What it does |
| --- | --- |
| `list_servers` | Saved sessions; no secrets |
| `run_command` | Run a non-interactive command on an SSH server |
| `upload`, `download` | Copy files or folders with scp |
| `open_terminal` | Open a saved session in a new RustXterm window, logged in |

```sh
claude mcp add -s user rustxterm -- /usr/bin/rustxterm --mcp
```

For ZCode, add `"rustxterm": {"command": "/usr/bin/rustxterm", "args": ["--mcp"]}`
under `mcp.servers` in `~/.zcode/cli/config.json`.

Logins come from the vault through an `SSH_ASKPASS` helper, or from your SSH keys and
agent. With a master password set the vault stays locked, so saved passwords do not
work here. Unknown host keys are accepted and remembered; a changed key is refused.

## Build & run

```bash
cargo run --release
```

On Nix or NixOS, use the flake: `nix run`, `nix build`, or `nix develop` for a shell in
which `cargo run` works. It also has an `overlays.default` that adds `pkgs.rustxterm`.

Config lives in `~/.config/rustxterm/rustxterm.toml`, and the password vault lives in
`vault.toml` (with `vault.key` when no master password is set) in the same folder.

To import profiles from MobaRust, use **Sessions → Import from MobaRust…** or run the
command below (add `--dry-run` to only list them). This imports SSH, SFTP, FTP, Telnet
and RDP profiles, groups, jump hosts and port forwards, and puts saved passwords and
key passphrases into the vault. The MobaRust passphrase is read from your OS keyring.

```bash
rustxterm --import-mobarust
```

To open a saved session from the command line (like MobaXterm's `-bookmark`):

```bash
rustxterm --bookmark "web-prod"
```

## Shortcuts

| Keys | Action |
|---|---|
| Ctrl+Shift+T | New local terminal |
| Ctrl+Shift+N | New session |
| Ctrl+Shift+W | Close tab |
| Ctrl+Tab / Ctrl+Shift+Tab | Next / previous tab |
| Ctrl+Shift+F | Find in terminal |
| Ctrl+Shift+M | Toggle MultiExec |
| Ctrl+Shift+C / Ctrl+Shift+V, Shift+Insert | Copy / paste |
| Shift+PgUp / Shift+PgDn | Scroll back |
| F11 | Fullscreen |

When a session ends, press **Return** to close the tab, **R** to restart it, or **S** to
save its output (same as MobaXterm).
