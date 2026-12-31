//! Connections with owning processes, and reverse DNS.
use super::{super::net::make, *};
use std::net::IpAddr;

#[cfg(any(target_os = "linux", test))]
fn tcp_state(s: &str) -> &'static str {
    match s {
        "01" => "Established",
        "02" => "SYN sent",
        "03" => "SYN received",
        "04" => "FIN wait 1",
        "05" => "FIN wait 2",
        "06" => "Time wait",
        "07" => "Closed",
        "08" => "Close wait",
        "09" => "Last ACK",
        "0A" => "Listening",
        "0B" => "Closing",
        _ => "Unknown",
    }
}

/// `0100007F:1F90` is 127.0.0.1:8080: each group of four bytes is in the byte order of the processor.
#[cfg(any(target_os = "linux", test))]
fn parse_endpoint(s: &str) -> Option<(IpAddr, u16)> {
    let (a, p) = s.split_once(':')?;
    let port = u16::from_str_radix(p, 16).ok()?;
    let mut bytes = vec![];
    for i in (0..a.len()).step_by(8) {
        bytes.extend(u32::from_str_radix(a.get(i..i + 8)?, 16).ok()?.to_ne_bytes());
    }
    let ip = match bytes.len() {
        4 => IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?),
        16 => IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?),
        _ => return None,
    };
    Some((ip, port))
}

/// One table of `/proc/net`. Returns each connection with the number of its socket.
#[cfg(any(target_os = "linux", test))]
fn parse_table(text: &str, protocol: &str) -> Vec<(u64, Connection)> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (local, lport) = parse_endpoint(f.get(1)?)?;
            let tcp = protocol.starts_with("TCP");
            let remote = parse_endpoint(f.get(2)?).filter(|(_, p)| *p != 0);
            Some((f.get(9)?.parse().ok()?, make(0, protocol, local, lport, remote, if tcp { tcp_state(f.get(3)?) } else { "Bound" })))
        })
        .collect()
}

/// Which process holds which open file. Without administrator rights this covers the processes of the current user.
#[cfg(target_os = "linux")]
pub fn open_files(mut each: impl FnMut(u32, &Path)) {
    for p in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = p.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        for f in std::fs::read_dir(p.path().join("fd")).into_iter().flatten().flatten() {
            if let Ok(t) = std::fs::read_link(f.path()) {
                each(pid, &t);
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub fn connections() -> Result<Vec<Connection>> {
    let mut owner = std::collections::HashMap::new();
    open_files(|pid, t| {
        let id = t.to_str().and_then(|t| t.strip_prefix("socket:[")?.strip_suffix(']')?.parse::<u64>().ok());
        id.map(|id| owner.entry(id).or_insert(pid));
    });
    let read = |f: &str| std::fs::read_to_string(format!("/proc/net/{f}"));
    let mut all = parse_table(&read("tcp").map_err(|e| Error::Unavailable("The connection table", e.to_string()))?, "TCP");
    // IPv6 can be turned off, which must not hide the rest.
    for (file, protocol) in [("tcp6", "TCPv6"), ("udp", "UDP"), ("udp6", "UDPv6")] {
        all.extend(read(file).map(|t| parse_table(&t, protocol)).unwrap_or_default());
    }
    Ok(all.into_iter().map(|(id, c)| Connection { pid: owner.get(&id).copied().unwrap_or(0), ..c }).collect())
}

/// Output of `lsof -F`: one field per line, `p` starts a process and `f` a file.
#[cfg(any(target_os = "macos", test))]
fn parse_lsof(text: &str) -> Vec<Connection> {
    fn endpoint(s: &str, v6: bool) -> Option<(IpAddr, u16)> {
        let (a, p) = s.rsplit_once(':')?;
        let any = if v6 { IpAddr::from([0u8; 16]) } else { IpAddr::from([0u8; 4]) };
        let a = a.trim_start_matches('[').trim_end_matches(']').split('%').next()?;
        Some((if a == "*" { any } else { a.parse().ok()? }, p.parse().ok()?))
    }
    #[derive(Default)]
    struct File {
        v6: bool,
        tcp: bool,
        name: String,
        state: String,
    }
    let mut out = vec![];
    let mut pid = 0u32;
    let mut file: Option<File> = None;
    let mut finish = |f: Option<File>, pid: u32| {
        let Some(f) = f else { return };
        let (local, remote) = f.name.split_once("->").map_or((f.name.as_str(), None), |(a, b)| (a, Some(b)));
        let Some((addr, port)) = endpoint(local, f.v6) else { return };
        let protocol = match (f.tcp, f.v6) {
            (true, false) => "TCP",
            (true, true) => "TCPv6",
            (false, false) => "UDP",
            _ => "UDPv6",
        };
        let state = match f.state.as_str() {
            "LISTEN" => "Listening",
            "ESTABLISHED" => "Established",
            "SYN_SENT" => "SYN sent",
            "SYN_RCVD" | "SYN_RECEIVED" => "SYN received",
            "FIN_WAIT_1" | "FIN_WAIT1" => "FIN wait 1",
            "FIN_WAIT_2" | "FIN_WAIT2" => "FIN wait 2",
            "CLOSE_WAIT" => "Close wait",
            "LAST_ACK" => "Last ACK",
            "TIME_WAIT" => "Time wait",
            "CLOSING" => "Closing",
            "CLOSED" => "Closed",
            _ if !f.tcp => "Bound",
            _ => "Unknown",
        };
        out.push(make(pid, protocol, addr, port, remote.and_then(|r| endpoint(r, f.v6)), state));
    };
    for l in text.lines().filter(|l| l.is_char_boundary(1)) {
        let (k, v) = l.split_at(1);
        match k {
            "p" => {
                finish(file.take(), pid);
                pid = v.parse().unwrap_or(0);
            }
            "f" => {
                finish(file.take(), pid);
                file = Some(File::default());
            }
            _ => {
                let Some(f) = &mut file else { continue };
                match k {
                    "t" => f.v6 = v == "IPv6",
                    "P" => f.tcp = v == "TCP",
                    "n" => f.name = v.into(),
                    "T" => f.state = v.strip_prefix("ST=").map_or(std::mem::take(&mut f.state), Into::into),
                    _ => {}
                }
            }
        }
    }
    finish(file.take(), pid);
    // A program can hold the same connection more than once.
    let mut seen = std::collections::HashSet::new();
    out.retain(|c| seen.insert((c.pid, c.protocol.clone(), c.local_addr.clone(), c.local_port, c.remote_addr.clone(), c.remote_port)));
    out
}

#[cfg(target_os = "macos")]
pub fn connections() -> Result<Vec<Connection>> {
    let (code, text) = tool("lsof", &["-nP", "-iTCP", "-iUDP", "-FptPnT"], Duration::from_secs(15))?;
    // Code 1 with no output means that nothing is open.
    if text.is_empty() && code != Some(1) {
        return Err(Error::Unavailable("The connection table", "lsof returned nothing".into()));
    }
    Ok(parse_lsof(&text))
}

pub fn reverse_dns(addr: &str) -> Option<String> {
    let ip: IpAddr = addr.parse().ok()?;
    let mut host = [0u8; 1025];
    let mut call =
        |sa: *const libc::sockaddr, len: usize| unsafe { libc::getnameinfo(sa, len as libc::socklen_t, host.as_mut_ptr().cast(), host.len() as _, std::ptr::null_mut(), 0, libc::NI_NAMEREQD) };
    // SAFETY: the address structures are plain data, live until the call returns, and their size is passed along.
    let rc = unsafe {
        match ip {
            IpAddr::V4(v) => {
                let mut sa: libc::sockaddr_in = std::mem::zeroed();
                sa.sin_family = libc::AF_INET as _;
                sa.sin_addr.s_addr = u32::from_ne_bytes(v.octets());
                call((&sa as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>())
            }
            IpAddr::V6(v) => {
                let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
                sa.sin6_family = libc::AF_INET6 as _;
                sa.sin6_addr.s6_addr = v.octets();
                call((&sa as *const libc::sockaddr_in6).cast(), std::mem::size_of::<libc::sockaddr_in6>())
            }
        }
    };
    let end = host.iter().position(|b| *b == 0)?;
    (rc == 0).then(|| String::from_utf8_lossy(&host[..end]).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_tables_are_read() {
        let t = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 777 1\n   1: 0201A8C0:C001 08080808:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 778 1\n  broken\n";
        let c = parse_table(t, "TCP");
        assert_eq!(c.len(), 2);
        assert_eq!((c[0].0, c[0].1.local_addr.as_str(), c[0].1.local_port, c[0].1.state.as_str(), c[0].1.remote_addr.clone()), (777, "127.0.0.1", 8080, "Listening", None));
        assert_eq!((c[1].1.remote_addr.as_deref(), c[1].1.remote_port, c[1].1.scope.as_str()), (Some("8.8.8.8"), Some(443), "internet"));
        assert_eq!(parse_endpoint("00000000000000000000000001000000:0016"), Some(("::1".parse().unwrap(), 22)));
        assert_eq!(parse_endpoint("xyz:1"), None);
    }

    #[test]
    fn lsof_output_is_read() {
        let t = "p300\nf5\ntIPv4\nPTCP\nn192.168.1.2:50000->93.184.216.34:443\nTST=ESTABLISHED\nTQR=0\nf6\ntIPv4\nPTCP\nn192.168.1.2:50000->93.184.216.34:443\nTST=ESTABLISHED\np301\nf3\ntIPv6\nPTCP\nn*:8080\nTST=LISTEN\nf4\ntIPv6\nPUDP\nn[fe80::1%en0]:5353\nf9\ntIPv4\nPUDP\nn*:*\n";
        let c = parse_lsof(t);
        assert_eq!(c.len(), 3, "{c:?}");
        assert_eq!((c[0].pid, c[0].remote_addr.as_deref(), c[0].remote_port, c[0].state.as_str()), (300, Some("93.184.216.34"), Some(443), "Established"));
        assert_eq!((c[1].pid, c[1].protocol.as_str(), c[1].local_addr.as_str(), c[1].scope.as_str()), (301, "TCPv6", "::", "listening"));
        assert_eq!((c[2].protocol.as_str(), c[2].local_addr.as_str(), c[2].state.as_str()), ("UDPv6", "fe80::1", "Bound"));
    }
}
