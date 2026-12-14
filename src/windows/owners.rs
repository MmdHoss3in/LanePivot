use super::packet::{Flow, Protocol};
use std::{collections::HashSet, io, net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr}, time::{Duration, Instant}};

const TCP_OWNER_PID_LISTENER: u32 = 3;
const TCP_OWNER_PID_ALL: u32 = 5;

#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(table: *mut u32, size: *mut u32, order: i32, family: u32, class: u32, reserved: u32) -> u32;
    fn GetExtendedUdpTable(table: *mut u32, size: *mut u32, order: i32, family: u32, class: u32, reserved: u32) -> u32;
    fn ConvertInterfaceAliasToLuid(alias: *const u16, luid: *mut u64) -> u32;
    fn ConvertInterfaceLuidToIndex(luid: *const u64, index: *mut u32) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
    fn QueryFullProcessImageNameW(process: isize, flags: u32, name: *mut u16, size: *mut u32) -> i32;
    fn CloseHandle(handle: isize) -> i32;
}

pub fn interface_luid(alias: &str) -> io::Result<u64> {
    let wide: Vec<_> = alias.encode_utf16().chain([0]).collect();
    let mut luid = 0;
    let status = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) };
    if status != 0 { return Err(io::Error::from_raw_os_error(status as i32)); }
    Ok(luid)
}

pub fn interface_index(alias: &str) -> io::Result<u32> {
    use windows_sys::Win32::NetworkManagement::{IpHelper::{GetIfEntry2, MIB_IF_ROW2}, Ndis::IfOperStatusUp};
    let luid = interface_luid(alias)?;
    let mut index = 0;
    let status = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) };
    if status != 0 { return Err(io::Error::from_raw_os_error(status as i32)); }
    let mut row = MIB_IF_ROW2 { InterfaceIndex: index, ..Default::default() };
    let status = unsafe { GetIfEntry2(&mut row) };
    if status != 0 { return Err(io::Error::from_raw_os_error(status as i32)); }
    if row.OperStatus != IfOperStatusUp { return Err(io::Error::other("Adapter is disconnected")); }
    Ok(index)
}

pub fn image_path(pid: u32) -> Option<String> {
    if pid == 0 { return None; }
    let handle = unsafe { OpenProcess(0x1000, 0, pid) };
    if handle == 0 { return None; }
    let mut name = vec![0u16; 1024];
    let mut size = name.len() as u32;
    let mut ok = unsafe { QueryFullProcessImageNameW(handle, 0, name.as_mut_ptr(), &mut size) };
    if ok == 0 && io::Error::last_os_error().raw_os_error() == Some(122) {
        name.resize(32768, 0);
        size = name.len() as u32;
        ok = unsafe { QueryFullProcessImageNameW(handle, 0, name.as_mut_ptr(), &mut size) };
    }
    unsafe { CloseHandle(handle); }
    if ok == 0 { return None; }
    Some(String::from_utf16_lossy(&name[..size as usize]))
}

pub struct Owners {
    storage: Vec<u32>,
    proxy_endpoints: Vec<SocketAddr>,
    proxy_pids: HashSet<u32>,
    proxy_lookup_at: Option<Instant>,
}

impl Owners {
    pub fn new() -> Self {
        Self { storage: vec![0; 4096], proxy_endpoints: Vec::new(), proxy_pids: HashSet::new(), proxy_lookup_at: None }
    }

    fn table(&mut self, ipv6: bool, udp: bool, tcp_class: u32) -> Option<&[u32]> {
        let family = if ipv6 { 23 } else { 2 };
        for _ in 0..4 {
            let mut size = (self.storage.len() * 4) as u32;
            let status = unsafe {
                if udp { GetExtendedUdpTable(self.storage.as_mut_ptr(), &mut size, 0, family, 1, 0) }
                else { GetExtendedTcpTable(self.storage.as_mut_ptr(), &mut size, 0, family, tcp_class, 0) }
            };
            if status == 0 { return self.storage.get(..size as usize / 4); }
            if status != 122 || size > 32 * 1024 * 1024 { return None; }
            self.storage.resize((size as usize).div_ceil(4) + 1024, 0);
        }
        None
    }

    pub fn is_local_proxy(&mut self, pid: u32, endpoints: &[SocketAddr]) -> bool {
        if endpoints.is_empty() { return false; }
        if self.proxy_endpoints != endpoints || self.proxy_lookup_at.is_none_or(|last| last.elapsed() >= Duration::from_secs(1)) {
            let mut owners = vec![None; endpoints.len()];
            for ipv6 in [false, true] {
                if let Some((&count, rows)) = self.table(ipv6, false, TCP_OWNER_PID_LISTENER).and_then(|table| table.split_first()) {
                    let width = if ipv6 { 14 } else { 6 };
                    for row in rows.chunks_exact(width).take(count as usize) {
                        let (bound, port, owner) = if ipv6 {
                            (crate::profile::normalize_ip(ipv6_address(&row[..4])), port_number(row[5]), row[13])
                        } else {
                            (ipv4_address(row[1]), port_number(row[2]), row[5])
                        };
                        for (endpoint, matched) in endpoints.iter().zip(&mut owners) {
                            if endpoint.port() != port || owner == 0 { continue; }
                            let ip = endpoint.ip();
                            let specificity = if ip == bound { 3 }
                                else if !bound.is_unspecified() { continue; }
                                else if ip.is_ipv6() == ipv6 { 2 }
                                // An IPv6 wildcard listener can also own IPv4 traffic.
                                else if ipv6 { 1 } else { continue; };
                            if matched.is_none_or(|(rank, _)| specificity > rank) { *matched = Some((specificity, owner)); }
                        }
                    }
                }
            }
            self.proxy_pids = owners.into_iter().flatten().map(|(_, owner)| owner).collect();
            self.proxy_endpoints = endpoints.to_vec();
            self.proxy_lookup_at = Some(Instant::now());
        }
        self.proxy_pids.contains(&pid)
    }

    pub fn pid(&mut self, flow: Flow) -> Option<u32> {
        let ipv6 = flow.src.is_ipv6();
        let udp = flow.protocol == Protocol::Udp;
        if let Some(pid) = self.find(flow, ipv6, udp) { return Some(pid); }
        if !ipv6 {
            // A dual-stack socket bound to :: can produce IPv4 datagrams.
            return self.find(flow, true, udp);
        }
        None
    }

    fn find(&mut self, flow: Flow, ipv6: bool, udp: bool) -> Option<u32> {
        let table = self.table(ipv6, udp, TCP_OWNER_PID_ALL)?;
        let (&count, rows) = table.split_first()?;
        let width = match (ipv6, udp) { (false, false) => 6, (false, true) => 3, (true, false) => 14, (true, true) => 7 };
        let mut exact = None;
        let mut wildcard = None;
        let mut exact_ambiguous = false;
        let mut wildcard_ambiguous = false;
        for row in rows.chunks_exact(width).take(count as usize) {
            let port = |i: usize| port_number(row[i]);
            let v4 = |i: usize| ipv4_address(row[i]);
            let v6 = |i: usize| crate::profile::normalize_ip(ipv6_address(&row[i..i + 4]));
            let (src, src_port, pid) = match (ipv6, udp) {
                (false, false) if v4(3) == flow.dst.ip() && port(4) == flow.dst.port() => (v4(1), port(2), row[5]),
                (true, false) if v6(6) == flow.dst.ip() && port(11) == flow.dst.port() => (v6(0), port(5), row[13]),
                (false, true) => (v4(0), port(1), row[2]),
                (true, true) => (v6(0), port(5), row[6]),
                _ => continue,
            };
            if pid == 0 || src_port != flow.src.port() { continue; }
            if src == flow.src.ip() {
                exact_ambiguous |= exact.is_some_and(|prev| prev != pid);
                exact = Some(pid);
            } else if udp && src.is_unspecified() {
                wildcard_ambiguous |= wildcard.is_some_and(|prev| prev != pid);
                wildcard = Some(pid);
            }
        }
        if exact.is_some() { if exact_ambiguous { None } else { exact } }
        else if wildcard_ambiguous { None }
        else { wildcard }
    }
}

fn port_number(word: u32) -> u16 { u16::from_be(word as u16) }

fn ipv4_address(word: u32) -> IpAddr { Ipv4Addr::from(word.to_ne_bytes()).into() }

fn ipv6_address(words: &[u32]) -> IpAddr {
    let mut octets = [0; 16];
    for (destination, source) in octets.chunks_exact_mut(4).zip(words) {
        destination.copy_from_slice(&source.to_ne_bytes());
    }
    Ipv6Addr::from(octets).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn finds_windows_listener_owners_for_local_proxy_endpoints() {
        let mut owners = Owners::new();
        let pid = std::process::id();
        for bind in ["127.0.0.1:0", "0.0.0.0:0", "[::1]:0", "[::]:0"] {
            let listener = TcpListener::bind(bind).unwrap();
            let endpoint = listener.local_addr().unwrap();
            let localhost = if endpoint.is_ipv4() { Ipv4Addr::LOCALHOST.into() } else { Ipv6Addr::LOCALHOST.into() };
            let configured = SocketAddr::new(localhost, endpoint.port());
            assert!(owners.is_local_proxy(pid, &[configured]), "{bind}");
            assert!(!owners.is_local_proxy(0, &[configured]));
        }
    }
}
