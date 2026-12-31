//! TCP/UDP endpoints with owning processes, address classification and reverse DNS.
use super::win::*;
use crate::{
    error::{Error, Result},
    model::*,
};
use std::{
    ffi::c_void,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
};
use windows_sys::Win32::{NetworkManagement::IpHelper::*, Networking::WinSock::*};

fn table(call: impl Fn(*mut c_void, *mut u32) -> u32) -> Result<Vec<u64>> {
    let mut size = 0u32;
    call(ptr::null_mut(), &mut size);
    // The table can grow between the two calls, so retry with some headroom.
    for _ in 0..5 {
        size += 4096;
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        match call(buf.as_mut_ptr().cast(), &mut size) {
            0 => return Ok(buf),
            122 => continue,
            e => return Err(Error::Unavailable("The connection table", format!("Windows error {e}"))),
        }
    }
    Err(Error::Unavailable("The connection table", "it kept changing size".into()))
}

/// # Safety
/// `buf` must hold a Windows owner-PID table whose rows are of type `T`.
unsafe fn rows<T: Copy>(buf: &[u64]) -> Vec<T> {
    let base = buf.as_ptr().cast::<u8>();
    let max = (std::mem::size_of_val(buf) - 4) / std::mem::size_of::<T>();
    let n = (*base.cast::<u32>() as usize).min(max);
    (0..n).map(|i| base.add(4 + i * std::mem::size_of::<T>()).cast::<T>().read_unaligned()).collect()
}

pub fn port(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

pub fn tcp_state(s: u32) -> &'static str {
    match s {
        1 => "Closed",
        2 => "Listening",
        3 => "SYN sent",
        4 => "SYN received",
        5 => "Established",
        6 => "FIN wait 1",
        7 => "FIN wait 2",
        8 => "Close wait",
        9 => "Closing",
        10 => "Last ACK",
        11 => "Time wait",
        12 => "Delete TCB",
        _ => "Unknown",
    }
}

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

fn make(pid: u32, protocol: &str, local: IpAddr, lport: u32, remote: Option<(IpAddr, u32)>, state: &str) -> Connection {
    let ts = now_ms();
    let remote = remote.filter(|(a, _)| !a.is_unspecified());
    Connection {
        pid,
        process: String::new(),
        app_key: None,
        protocol: protocol.into(),
        local_addr: local.to_string(),
        local_port: port(lport),
        remote_addr: remote.map(|(a, _)| a.to_string()),
        remote_port: remote.map(|(_, p)| port(p)),
        state: state.into(),
        scope: remote.map_or("listening", |(a, _)| scope(a)).into(),
        hostname: None,
        first_seen: ts,
        last_seen: ts,
        active: true,
    }
}

pub fn connections() -> Result<Vec<Connection>> {
    let v4 = |raw: u32| IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()));
    let v6 = |raw: [u8; 16]| IpAddr::V6(Ipv6Addr::from(raw));
    let (inet, inet6) = (AF_INET as u32, AF_INET6 as u32);
    let mut out = vec![];
    unsafe {
        let t = table(|p, s| GetExtendedTcpTable(p, s, 0, inet, TCP_TABLE_OWNER_PID_ALL, 0))?;
        out.extend(
            rows::<MIB_TCPROW_OWNER_PID>(&t).into_iter().map(|r| make(r.dwOwningPid, "TCP", v4(r.dwLocalAddr), r.dwLocalPort, Some((v4(r.dwRemoteAddr), r.dwRemotePort)), tcp_state(r.dwState))),
        );
        // IPv6 or UDP being unavailable must not hide the IPv4 results.
        if let Ok(t) = table(|p, s| GetExtendedTcpTable(p, s, 0, inet6, TCP_TABLE_OWNER_PID_ALL, 0)) {
            out.extend(
                rows::<MIB_TCP6ROW_OWNER_PID>(&t).into_iter().map(|r| make(r.dwOwningPid, "TCPv6", v6(r.ucLocalAddr), r.dwLocalPort, Some((v6(r.ucRemoteAddr), r.dwRemotePort)), tcp_state(r.dwState))),
            );
        }
        if let Ok(t) = table(|p, s| GetExtendedUdpTable(p, s, 0, inet, UDP_TABLE_OWNER_PID, 0)) {
            out.extend(rows::<MIB_UDPROW_OWNER_PID>(&t).into_iter().map(|r| make(r.dwOwningPid, "UDP", v4(r.dwLocalAddr), r.dwLocalPort, None, "Bound")));
        }
        if let Ok(t) = table(|p, s| GetExtendedUdpTable(p, s, 0, inet6, UDP_TABLE_OWNER_PID, 0)) {
            out.extend(rows::<MIB_UDP6ROW_OWNER_PID>(&t).into_iter().map(|r| make(r.dwOwningPid, "UDPv6", v6(r.ucLocalAddr), r.dwLocalPort, None, "Bound")));
        }
    }
    Ok(out)
}

pub fn reverse_dns(addr: &str) -> Option<String> {
    let ip: IpAddr = addr.parse().ok()?;
    unsafe {
        let mut wsa: WSADATA = std::mem::zeroed();
        if WSAStartup(0x0202, &mut wsa) != 0 {
            return None;
        }
        let mut host = [0u16; 1025];
        let mut call = |sa: *const c_void, len: usize| GetNameInfoW(sa.cast(), len as _, host.as_mut_ptr(), 1025, ptr::null_mut(), 0, NI_NAMEREQD as i32);
        let rc = match ip {
            IpAddr::V4(v) => {
                let mut sa: SOCKADDR_IN = std::mem::zeroed();
                sa.sin_family = AF_INET;
                sa.sin_addr.S_un.S_addr = u32::from_ne_bytes(v.octets());
                call((&sa as *const SOCKADDR_IN).cast(), std::mem::size_of::<SOCKADDR_IN>())
            }
            IpAddr::V6(v) => {
                let mut sa: SOCKADDR_IN6 = std::mem::zeroed();
                sa.sin6_family = AF_INET6;
                sa.sin6_addr.u.Byte = v.octets();
                call((&sa as *const SOCKADDR_IN6).cast(), std::mem::size_of::<SOCKADDR_IN6>())
            }
        };
        WSACleanup();
        (rc == 0).then(|| from_wide(&host))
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
    fn ports_are_network_order() {
        assert_eq!(port(0xBB01), 443);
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
