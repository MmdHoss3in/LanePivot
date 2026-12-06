use super::packet::{Flow, Protocol};
use std::{io, net::{IpAddr, Ipv4Addr, Ipv6Addr}};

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
    let luid = interface_luid(alias)?;
    let mut index = 0;
    let status = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) };
    if status != 0 { return Err(io::Error::from_raw_os_error(status as i32)); }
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

pub struct Owners { storage: Vec<u32> }

impl Owners {
    pub fn new() -> Self { Self { storage: vec![0; 4096] } }

    fn table(&mut self, ipv6: bool, udp: bool) -> Option<&[u32]> {
        let family = if ipv6 { 23 } else { 2 };
        for _ in 0..4 {
            let mut size = (self.storage.len() * 4) as u32;
            let status = unsafe {
                if udp { GetExtendedUdpTable(self.storage.as_mut_ptr(), &mut size, 0, family, 1, 0) }
                else { GetExtendedTcpTable(self.storage.as_mut_ptr(), &mut size, 0, family, 5, 0) }
            };
            if status == 0 { return self.storage.get(..size as usize / 4); }
            if status != 122 || size > 32 * 1024 * 1024 { return None; }
            self.storage.resize((size as usize).div_ceil(4) + 1024, 0);
        }
        None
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
        let table = self.table(ipv6, udp)?;
        let (&count, rows) = table.split_first()?;
        let width = match (ipv6, udp) { (false, false) => 6, (false, true) => 3, (true, false) => 14, (true, true) => 7 };
        let mut exact = None;
        let mut wildcard = None;
        let mut exact_ambiguous = false;
        let mut wildcard_ambiguous = false;
        for row in rows.chunks_exact(width).take(count as usize) {
            let port = |i: usize| u16::from_be(row[i] as u16);
            let v4 = |i: usize| IpAddr::V4(Ipv4Addr::from(row[i].to_ne_bytes()));
            let v6 = |i: usize| {
                let mut octets = [0; 16];
                for (destination, source) in octets.chunks_exact_mut(4).zip(&row[i..i + 4]) {
                    destination.copy_from_slice(&source.to_ne_bytes());
                }
                IpAddr::V6(Ipv6Addr::from(octets))
            };
            let normalize = |ip| match ip {
                IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
                ip => ip,
            };
            let (src, src_port, pid) = match (ipv6, udp) {
                (false, false) if v4(3) == flow.dst.ip() && port(4) == flow.dst.port() => (v4(1), port(2), row[5]),
                (true, false) if normalize(v6(6)) == flow.dst.ip() && port(11) == flow.dst.port() => (normalize(v6(0)), port(5), row[13]),
                (false, true) => (v4(0), port(1), row[2]),
                (true, true) => (normalize(v6(0)), port(5), row[6]),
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
