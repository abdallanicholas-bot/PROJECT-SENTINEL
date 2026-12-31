//! TCP/UDP endpoints with owning processes, address classification and reverse DNS.
use crate::model::*;
use std::net::IpAddr;

#[cfg(unix)]
pub use super::unix::net::{connections, reverse_dns};
#[cfg(windows)]
pub use super::win_net::{connections, reverse_dns};

/// `loopback`, `local network`, `internet`, `listening` or `multicast`. A description, not a verdict.
pub fn scope(ip: IpAddr) -> &'static str {
    let ip = match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v => v,
    };
    if ip.is_unspecified() {
        return "listening";
    }
    if ip.is_loopback() {
        return "loopback";
    }
    if ip.is_multicast() {
        return "multicast";
    }
    let local = match ip {
        IpAddr::V4(v) => v.is_private() || v.is_link_local() || (v.octets()[0] == 100 && v.octets()[1] & 0xC0 == 64),
        IpAddr::V6(v) => v.segments()[0] & 0xfe00 == 0xfc00 || v.segments()[0] & 0xffc0 == 0xfe80,
    };
    if local {
        "local network"
    } else {
        "internet"
    }
}

pub(super) fn make(pid: u32, protocol: &str, local: IpAddr, lport: u16, remote: Option<(IpAddr, u16)>, state: &str) -> Connection {
    let ts = now_ms();
    let remote = remote.filter(|(a, _)| !a.is_unspecified());
    Connection {
        pid,
        process: String::new(),
        app_key: None,
        protocol: protocol.into(),
        local_addr: local.to_string(),
        local_port: lport,
        remote_addr: remote.map(|(a, _)| a.to_string()),
        remote_port: remote.map(|(_, p)| p),
        state: state.into(),
        scope: remote.map_or("listening", |(a, _)| scope(a)).into(),
        hostname: None,
        first_seen: ts,
        last_seen: ts,
        active: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_described_by_scope() {
        let s = |a: &str| scope(a.parse().unwrap());
        assert_eq!(s("127.0.0.1"), "loopback");
        assert_eq!(s("::ffff:192.168.1.4"), "local network");
        assert_eq!(s("172.32.0.1"), "internet");
        assert_eq!(s("100.64.1.1"), "local network");
        assert_eq!(s("fe80::1"), "local network");
        assert_eq!(s("2606:4700::1111"), "internet");
        assert_eq!(s("0.0.0.0"), "listening");
    }

    #[test]
    fn a_live_listener_is_attributed_to_this_process() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let want = l.local_addr().unwrap().port();
        let c = connections().unwrap();
        let c = c.iter().find(|c| c.local_port == want && c.protocol == "TCP").unwrap();
        assert_eq!((c.pid, c.state.as_str(), c.remote_addr.clone()), (std::process::id(), "Listening", None));
    }
}
