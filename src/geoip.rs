//! Is a server in Iran? Uses the Iranian address space published by RIPE NCC
//! (assets/iran-ip.txt), so the global proxy can be limited to those servers.

use std::net::{IpAddr, ToSocketAddrs};
use std::sync::OnceLock;
use std::time::Duration;

const DATA: &str = include_str!("../assets/iran-ip.txt");

/// Inclusive address ranges, IPv6 widened to u128 like IPv4.
struct Ranges {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

fn ranges() -> &'static Ranges {
    static R: OnceLock<Ranges> = OnceLock::new();
    R.get_or_init(|| {
        let (mut v4, mut v6) = (vec![], vec![]);
        for line in DATA.lines().filter(|l| !l.starts_with('#')) {
            if let Some((start, count)) = line.split_once(' ') {
                if let (Ok(ip), Ok(n)) = (start.parse::<std::net::Ipv4Addr>(), count.parse::<u32>()) {
                    let a = u32::from(ip);
                    v4.push((a, a.saturating_add(n.saturating_sub(1))));
                }
            } else if let Some((prefix, len)) = line.split_once('/') {
                if let (Ok(ip), Ok(len)) = (prefix.parse::<std::net::Ipv6Addr>(), len.parse::<u32>()) {
                    let a = u128::from(ip);
                    let host_bits = 128 - len.min(128);
                    let span = if host_bits == 128 { u128::MAX } else { (1u128 << host_bits) - 1 };
                    v6.push((a, a | span));
                }
            }
        }
        v4.sort_unstable();
        v6.sort_unstable();
        Ranges { v4, v6 }
    })
}

fn within<T: Ord + Copy>(list: &[(T, T)], x: T) -> bool {
    // Last range starting at or before x; allocations do not overlap.
    let i = list.partition_point(|(start, _)| *start <= x);
    i > 0 && x <= list[i - 1].1
}

pub fn is_iran_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => within(&ranges().v4, u32::from(a)),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => within(&ranges().v4, u32::from(v4)),
            None => within(&ranges().v6, u128::from(a)),
        },
    }
}

/// True when `host` is, or resolves to, an Iranian address. A name that does not
/// resolve within two seconds counts as not Iranian.
pub fn host_in_iran(host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_iran_ip(ip);
    }
    if host.is_empty() {
        return false;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let name = host.to_string();
    std::thread::spawn(move || {
        let ips: Vec<IpAddr> = (name.as_str(), 0).to_socket_addrs().map(|a| a.map(|s| s.ip()).collect()).unwrap_or_default();
        let _ = tx.send(ips);
    });
    rx.recv_timeout(Duration::from_secs(2)).is_ok_and(|ips| ips.into_iter().any(is_iran_ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iranian_ranges_match_and_others_do_not() {
        // first and last address of 2.144.0.0 + 262144 (2.144.0.0 – 2.147.255.255)
        assert!(is_iran_ip("2.144.0.0".parse().unwrap()));
        assert!(is_iran_ip("2.147.255.255".parse().unwrap()));
        assert!(!is_iran_ip("2.148.0.0".parse().unwrap()));
        assert!(is_iran_ip("2001:67c:2728::1".parse().unwrap()));
        assert!(is_iran_ip("::ffff:2.144.1.1".parse().unwrap()));
        for other in ["1.1.1.1", "8.8.8.8", "127.0.0.1", "10.0.0.5", "2606:4700::1111"] {
            assert!(!is_iran_ip(other.parse().unwrap()), "{other}");
        }
        assert!(host_in_iran("[2001:67c:2728::1]"));
        assert!(!host_in_iran("localhost"));
    }
}
