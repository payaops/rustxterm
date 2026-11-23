//! `rustxterm --proxy-connect <socks4|socks5|http> <proxy-host> <proxy-port> <host> <port> [user]`
//!
//! A tiny OpenSSH `ProxyCommand`: opens a tunnel through a SOCKS4a / SOCKS5 /
//! HTTP CONNECT proxy, then relays stdin/stdout ⇄ the tunnel. The proxy password
//! comes from `RUSTXTERM_PROXY_PASSWORD`, never from the command line.

use std::io::{Read, Write};
use std::net::TcpStream;

pub const PASSWORD_ENV: &str = "RUSTXTERM_PROXY_PASSWORD";
/// File that also receives our error messages (the MCP server reads it back).
pub const ERRORS_ENV: &str = "RUSTXTERM_PROXY_ERRORS";

/// With ControlPersist, ssh points our stderr at /dev/null: the terminal would
/// only show "Connection closed". Write the reason to the terminal itself then.
fn report(msg: &str) {
    let line = format!("rustxterm proxy: {msg}");
    eprintln!("{line}");
    if std::fs::read_link("/proc/self/fd/2").is_ok_and(|p| p == std::path::Path::new("/dev/null")) {
        if let Ok(mut tty) = std::fs::OpenOptions::new().write(true).open("/dev/tty") {
            let _ = write!(tty, "{line}\r\n");
        }
    }
    if let Some(path) = std::env::var_os(ERRORS_ENV) {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{line}");
        }
    }
}

/// Proxy login: user and (possibly empty) password.
pub struct Auth<'a> {
    pub user: &'a str,
    pub password: &'a str,
}

/// SOCKS5 reply codes (RFC 1928) in words.
fn socks5_error(code: u8, port: u16) -> String {
    let why = match code {
        1 => "general proxy failure".to_string(),
        2 => format!("the proxy's rules do not allow connections to this server or to port {port}; many proxy services block port 22"),
        3 => "network unreachable from the proxy".into(),
        4 => "host unreachable from the proxy".into(),
        5 => "connection refused by the server".into(),
        6 => "connection timed out at the proxy".into(),
        7 => "command not supported by the proxy".into(),
        8 => "address type not supported by the proxy".into(),
        _ => "unknown error".into(),
    };
    format!("SOCKS5 connect failed: {why} (code {code})")
}

fn handshake(s: &mut TcpStream, kind: &str, host: &str, port: u16, auth: Option<&Auth>) -> Result<(), String> {
    let e = |x: std::io::Error| format!("proxy: {x}");
    match kind {
        "socks5" => {
            // offer "no auth", plus username/password (RFC 1929) when we have a login
            s.write_all(if auth.is_some() { &[5, 2, 0, 2] } else { &[5, 1, 0] }).map_err(e)?;
            let mut r = [0u8; 2];
            s.read_exact(&mut r).map_err(e)?;
            match (r[1], auth) {
                (0, _) => {}
                (2, Some(a)) => {
                    if a.user.len() > 255 || a.password.len() > 255 {
                        return Err("proxy user or password too long".into());
                    }
                    let mut req = vec![1, a.user.len() as u8];
                    req.extend_from_slice(a.user.as_bytes());
                    req.push(a.password.len() as u8);
                    req.extend_from_slice(a.password.as_bytes());
                    s.write_all(&req).map_err(e)?;
                    let mut st = [0u8; 2];
                    s.read_exact(&mut st).map_err(e)?;
                    if st[1] != 0 {
                        return Err("SOCKS5 proxy rejected the user name or password".into());
                    }
                }
                (2, None) => return Err("SOCKS5 proxy needs a user name and password".into()),
                _ => return Err("SOCKS5 proxy offered no usable login method".into()),
            }
            if host.len() > 255 {
                return Err("host name too long".into());
            }
            let mut req = vec![5, 1, 0, 3, host.len() as u8];
            req.extend_from_slice(host.as_bytes());
            req.extend_from_slice(&port.to_be_bytes());
            s.write_all(&req).map_err(e)?;
            let mut head = [0u8; 4];
            s.read_exact(&mut head).map_err(e)?;
            if head[1] != 0 {
                return Err(socks5_error(head[1], port));
            }
            let skip = match head[3] {
                1 => 4 + 2,
                4 => 16 + 2,
                3 => {
                    let mut l = [0u8; 1];
                    s.read_exact(&mut l).map_err(e)?;
                    l[0] as usize + 2
                }
                _ => return Err("SOCKS5: bad reply".into()),
            };
            let mut rest = vec![0u8; skip];
            s.read_exact(&mut rest).map_err(e)
        }
        "socks4" => {
            // SOCKS4a: IP 0.0.0.1 + host name lets the proxy resolve it
            let mut req = vec![4, 1];
            req.extend_from_slice(&port.to_be_bytes());
            req.extend_from_slice(&[0, 0, 0, 1]);
            // SOCKS4 has no password, only a user id
            req.extend_from_slice(auth.map_or("", |a| a.user).as_bytes());
            req.push(0);
            req.extend_from_slice(host.as_bytes());
            req.push(0);
            s.write_all(&req).map_err(e)?;
            let mut r = [0u8; 8];
            s.read_exact(&mut r).map_err(e)?;
            if r[1] == 0x5a { Ok(()) } else { Err(format!("SOCKS4 connect rejected (code {:#x})", r[1])) }
        }
        "http" => {
            let login = auth.map_or(String::new(), |a| {
                use base64::Engine;
                let token = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", a.user, a.password));
                format!("Proxy-Authorization: Basic {token}\r\n")
            });
            write!(s, "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{login}\r\n").map_err(e)?;
            let mut buf = Vec::new();
            let mut b = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") {
                if s.read(&mut b).map_err(e)? == 0 || buf.len() > 16384 {
                    return Err("HTTP proxy closed the connection".into());
                }
                buf.push(b[0]);
            }
            let status = String::from_utf8_lossy(&buf);
            let line = status.lines().next().unwrap_or("");
            match line.split_whitespace().nth(1) {
                Some("200") => Ok(()),
                Some("407") if auth.is_none() => Err("HTTP proxy needs a user name and password".into()),
                Some("407") => Err("HTTP proxy rejected the user name or password".into()),
                _ => Err(format!("HTTP proxy: {line}")),
            }
        }
        other => Err(format!("unknown proxy type '{other}'")),
    }
}

pub fn run(args: &[String]) -> i32 {
    let (kind, phost, pport, host, port, user) = match args {
        [k, ph, pp, h, p] => (k, ph, pp, h, p, None),
        [k, ph, pp, h, p, u] => (k, ph, pp, h, p, Some(u.as_str()).filter(|u| !u.is_empty())),
        _ => {
            eprintln!("usage: rustxterm --proxy-connect <socks4|socks5|http> <proxy-host> <proxy-port> <host> <port> [user]");
            return 2;
        }
    };
    let password = std::env::var(PASSWORD_ENV).unwrap_or_default();
    if user.is_some() && password.is_empty() && kind != "socks4" {
        report("no saved password for the proxy user (is the password vault locked?)");
    }
    let auth = user.map(|user| Auth { user, password: &password });
    let (Ok(pport), Ok(port)) = (pport.parse::<u16>(), port.parse::<u16>()) else {
        report("invalid port");
        return 2;
    };
    let mut sock = match TcpStream::connect((phost.as_str(), pport)) {
        Ok(s) => s,
        Err(e) => {
            report(&format!("cannot reach {phost}:{pport}: {e}"));
            return 1;
        }
    };
    if let Err(e) = handshake(&mut sock, kind, host, port, auth.as_ref()) {
        report(&e);
        return 1;
    }
    let mut up = sock.try_clone().expect("clone socket");
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut std::io::stdin().lock(), &mut up);
        let _ = up.shutdown(std::net::Shutdown::Write);
    });
    let mut out = std::io::stdout().lock();
    let mut buf = [0u8; 32768];
    loop {
        match sock.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.write_all(&buf[..n]).and_then(|_| out.flush()).is_err() {
                    break;
                }
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn socks5_handshake_against_fake_proxy() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut greet = [0u8; 3];
            c.read_exact(&mut greet).unwrap();
            assert_eq!(greet, [5, 1, 0]);
            c.write_all(&[5, 0]).unwrap();
            let mut head = [0u8; 5];
            c.read_exact(&mut head).unwrap();
            let mut rest = vec![0u8; head[4] as usize + 2];
            c.read_exact(&mut rest).unwrap();
            assert_eq!(&rest[..head[4] as usize], b"example.com");
            assert_eq!(&rest[head[4] as usize..], &22u16.to_be_bytes());
            c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        });
        let mut s = TcpStream::connect(addr).unwrap();
        handshake(&mut s, "socks5", "example.com", 22, None).unwrap();
        srv.join().unwrap();
    }

    #[test]
    fn http_connect_rejection_is_reported() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            // read the whole request before answering, or the client may see a reset
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") && c.read(&mut b).unwrap_or(0) == 1 {
                req.push(b[0]);
            }
            c.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").unwrap();
        });
        let mut s = TcpStream::connect(addr).unwrap();
        let err = handshake(&mut s, "http", "h", 22, None).unwrap_err();
        assert!(err.contains("403"), "{err}");
    }

    #[test]
    fn socks5_username_password_login() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut greet = [0u8; 4];
            c.read_exact(&mut greet).unwrap();
            assert_eq!(greet, [5, 2, 0, 2]);
            c.write_all(&[5, 2]).unwrap();
            let mut sub = [0u8; 2 + 5 + 1 + 6];
            c.read_exact(&mut sub).unwrap();
            assert_eq!(&sub, b"\x01\x05alice\x06s3cret");
            c.write_all(&[1, 0]).unwrap();
            let mut head = [0u8; 5];
            c.read_exact(&mut head).unwrap();
            let mut rest = vec![0u8; head[4] as usize + 2];
            c.read_exact(&mut rest).unwrap();
            c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            // a wrong password on the next connection is reported as such
            let (mut c, _) = l.accept().unwrap();
            c.read_exact(&mut greet).unwrap();
            c.write_all(&[5, 2]).unwrap();
            c.read_exact(&mut sub).unwrap();
            c.write_all(&[1, 1]).unwrap();
        });
        let auth = Auth { user: "alice", password: "s3cret" };
        let mut s = TcpStream::connect(addr).unwrap();
        handshake(&mut s, "socks5", "example.com", 22, Some(&auth)).unwrap();
        let mut s = TcpStream::connect(addr).unwrap();
        let err = handshake(&mut s, "socks5", "example.com", 22, Some(&auth)).unwrap_err();
        assert!(err.contains("rejected"), "{err}");
        srv.join().unwrap();
    }

    #[test]
    fn http_connect_sends_basic_login() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") && c.read(&mut b).unwrap_or(0) == 1 {
                req.push(b[0]);
            }
            c.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            String::from_utf8(req).unwrap()
        });
        let mut s = TcpStream::connect(addr).unwrap();
        handshake(&mut s, "http", "h", 22, Some(&Auth { user: "alice", password: "s3cret" })).unwrap();
        // base64("alice:s3cret")
        assert!(srv.join().unwrap().contains("Proxy-Authorization: Basic YWxpY2U6czNjcmV0\r\n"));
    }
}
