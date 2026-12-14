use super::{divert::{Address, Divert}, packet::{udp_reply, Flow}};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::HashMap,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket},
    os::windows::io::AsRawSocket,
    sync::{mpsc::{Receiver, RecvTimeoutError}, Arc, Mutex, atomic::{AtomicBool, Ordering}},
    thread,
    time::{Duration, Instant},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const UDP_IDLE: Duration = Duration::from_secs(120);
const POLL: Duration = Duration::from_millis(12);
const TCP_POLL: Duration = Duration::from_millis(250);

#[derive(Default)]
pub(super) struct RelayStop {
    stopped: AtomicBool,
    tcp: Mutex<HashMap<usize, TcpStream>>,
}

impl RelayStop {
    pub fn requested(&self) -> bool { self.stopped.load(Ordering::Acquire) }

    pub fn request(&self) {
        let tcp = self.tcp.lock().unwrap();
        self.stopped.store(true, Ordering::Release);
        for socket in tcp.values() {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }

    fn track(&self, stream: &TcpStream) -> io::Result<TrackedSocket<'_>> {
        let mut tcp = self.tcp.lock().unwrap();
        if self.requested() { return Err(io::Error::from(io::ErrorKind::Interrupted)); }
        let cloned = stream.try_clone()?;
        let id = cloned.as_raw_socket() as usize;
        tcp.insert(id, cloned);
        Ok(TrackedSocket { stop: self, id })
    }
}

struct TrackedSocket<'a> {
    stop: &'a RelayStop,
    id: usize,
}

impl Drop for TrackedSocket<'_> {
    fn drop(&mut self) { self.stop.tcp.lock().unwrap().remove(&self.id); }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyKind { Socks5, Http, Https }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proxy {
    pub kind: ProxyKind,
    pub host: String,
    pub addresses: Vec<SocketAddr>,
}

type Endpoint = (String, u16, Option<u32>);

#[derive(Default)]
struct ProxyHealth {
    failed: HashMap<Endpoint, bool>,
}

impl ProxyHealth {
    fn count(&self) -> usize { self.failed.values().filter(|&&failed| failed).count() }

    fn activate(&mut self, endpoints: impl Iterator<Item = Endpoint>) {
        self.failed = endpoints.map(|key| {
            let failed = self.failed.get(&key).copied().unwrap_or(false);
            (key, failed)
        }).collect();
    }

    fn update(&mut self, key: &Endpoint, failed: bool) -> bool {
        // A connection started on a previous profile can finish after a switch.
        let Some(old) = self.failed.get_mut(key) else { return false; };
        std::mem::replace(old, failed) != failed
    }
}

// Each worker has one active policy. Keep only the endpoints it still uses.
static HEALTH: std::sync::LazyLock<Mutex<ProxyHealth>> = std::sync::LazyLock::new(Default::default);

pub(super) fn activate_proxies<'a>(routes: impl Iterator<Item = &'a Route>) {
    let mut health = HEALTH.lock().unwrap();
    let previous = health.count();
    health.activate(routes.filter_map(|route| Some(route.proxy.as_ref()?.endpoint(route.interface))));
    if health.count() != previous { let _ = writeln!(io::stderr(), "Unreachable proxy endpoints: {}", health.count()); }
}

impl Proxy {
    fn endpoint(&self, interface: Option<u32>) -> Endpoint {
        (self.host.to_ascii_lowercase(), self.addresses[0].port(), interface)
    }

    pub fn has_loopback(&self) -> bool {
        self.addresses.iter().any(|a| crate::profile::normalize_ip(a.ip()).is_loopback())
    }

    fn connect(&self, interface: Option<u32>, stop: &RelayStop) -> io::Result<TcpStream> {
        let result = self.try_addresses(interface, stop);
        if !stop.requested() {
            let mut health = HEALTH.lock().unwrap();
            if health.update(&self.endpoint(interface), result.is_err()) {
                let _ = writeln!(io::stderr(), "Unreachable proxy endpoints: {}", health.count());
            }
        }
        result
    }

    fn try_addresses(&self, interface: Option<u32>, stop: &RelayStop) -> io::Result<TcpStream> {
        let deadline = Instant::now() + CONNECT_TIMEOUT;
        let mut last = io::Error::other("No proxy addresses available");
        for (index, address) in self.addresses.iter().enumerate() {
            if stop.requested() { return Err(io::ErrorKind::Interrupted.into()); }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() { break; }
            let attempts = (self.addresses.len() - index).min(4) as u32;
            match tcp_socket(*address, interface, remaining / attempts) {
                Ok(stream) => return Ok(stream),
                Err(error) => last = error,
            }
        }
        Err(io::Error::new(last.kind(), format!("Cannot reach proxy on any resolved address: {last}")))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub interface: Option<u32>,
    pub proxy: Option<Proxy>,
}

#[link(name = "ws2_32")]
extern "system" {
    fn setsockopt(socket: usize, level: i32, name: i32, value: *const u32, length: i32) -> i32;
    fn WSAGetLastError() -> i32;
}

pub fn socket(ipv6: bool, udp: bool, interface: Option<u32>) -> io::Result<Socket> {
    let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let (kind, protocol) = if udp { (Type::DGRAM, Protocol::UDP) } else { (Type::STREAM, Protocol::TCP) };
    let socket = Socket::new(domain, kind, Some(protocol))?;
    if let Some(index) = interface {
        let value = if ipv6 { index } else { index.to_be() };
        // IP_UNICAST_IF and IPV6_UNICAST_IF share option number 31.
        if unsafe { setsockopt(socket.as_raw_socket() as usize, if ipv6 { 41 } else { 0 }, 31, &value, 4) } != 0 {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
    }
    Ok(socket)
}

fn tcp_socket(address: SocketAddr, interface: Option<u32>, timeout: Duration) -> io::Result<TcpStream> {
    let socket = socket(address.is_ipv6(), false, interface)?;
    socket.connect_timeout(&address.into(), timeout)?;
    let stream: TcpStream = socket.into();
    stream.set_read_timeout(Some(CONNECT_TIMEOUT))?;
    stream.set_write_timeout(Some(CONNECT_TIMEOUT))?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

pub fn listener(ipv6: bool) -> io::Result<std::net::TcpListener> {
    let socket = socket(ipv6, false, None)?;
    if ipv6 { socket.set_only_v6(true)?; }
    let enabled = 1u32;
    // SO_EXCLUSIVEADDRUSE prevents another listener from sharing the relay port.
    if unsafe { setsockopt(socket.as_raw_socket() as usize, 0xffff, -5, &enabled, 4) } != 0 {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    let address = if ipv6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) };
    socket.bind(&SocketAddr::new(address, 0).into())?;
    socket.listen(128)?;
    Ok(socket.into())
}

fn ip_bytes(address: SocketAddr, bytes: &mut Vec<u8>) {
    match address.ip() {
        IpAddr::V4(ip) => { bytes.push(1); bytes.extend(ip.octets()); }
        IpAddr::V6(ip) => { bytes.push(4); bytes.extend(ip.octets()); }
    }
    bytes.extend(address.port().to_be_bytes());
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn read_address(mut source: impl Read, kind: u8) -> io::Result<SocketAddr> {
    let mut buffer = [0; 16];
    let mut name = None;
    let ip = match kind {
        1 => {
            source.read_exact(&mut buffer[..4])?;
            IpAddr::V4(Ipv4Addr::new(buffer[0], buffer[1], buffer[2], buffer[3]))
        }
        4 => {
            source.read_exact(&mut buffer)?;
            IpAddr::V6(Ipv6Addr::from(buffer))
        }
        3 => {
            source.read_exact(&mut buffer[..1])?;
            let mut hostname = vec![0; usize::from(buffer[0])];
            source.read_exact(&mut hostname)?;
            name = Some(String::from_utf8(hostname).map_err(|_| invalid("Invalid SOCKS5 relay hostname"))?);
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
        _ => return Err(invalid("Invalid SOCKS5 address type")),
    };
    source.read_exact(&mut buffer[..2])?;
    let port = u16::from_be_bytes([buffer[0], buffer[1]]);
    if let Some(hostname) = name {
        return (hostname.as_str(), port).to_socket_addrs()?.next().ok_or_else(|| invalid("Unresolved SOCKS5 relay"));
    }
    Ok(SocketAddr::new(ip, port))
}

fn socks(stream: &mut TcpStream, command: u8, address: SocketAddr) -> io::Result<SocketAddr> {
    stream.write_all(&[5, 1, 0])?;
    let mut method = [0; 2];
    stream.read_exact(&mut method)?;
    if method != [5, 0] { return Err(invalid("SOCKS5 proxy did not accept no-authentication mode")); }
    let mut request = vec![5, command, 0];
    ip_bytes(address, &mut request);
    stream.write_all(&request)?;
    let mut header = [0; 4];
    stream.read_exact(&mut header)?;
    if header[0] != 5 || header[2] != 0 { return Err(invalid("Invalid SOCKS5 response")); }
    if header[1] != 0 {
        return Err(invalid(format!("SOCKS5 command {command} rejected (reply {})", header[1])));
    }
    read_address(stream, header[3])
}

fn http_connect(stream: &mut (impl Read + Write), destination: SocketAddr) -> io::Result<()> {
    write!(stream, "CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n\r\n")?;
    stream.flush()?;
    let mut header = Vec::new();
    let mut one = [0];
    while !header.ends_with(b"\r\n\r\n") {
        if header.len() >= 16 * 1024 { return Err(invalid("Oversized HTTP CONNECT response")); }
        stream.read_exact(&mut one)?;
        header.push(one[0]);
    }
    let response = String::from_utf8_lossy(&header);
    let mut status = response.lines().next().unwrap_or_default().split_ascii_whitespace();
    if !status.next().is_some_and(|version| version.starts_with("HTTP/")) ||
        !status.next().and_then(|code| code.parse::<u16>().ok()).is_some_and(|code| (200..300).contains(&code)) {
        return Err(invalid(format!("HTTP CONNECT refused: {}", response.lines().next().unwrap_or_default())));
    }
    Ok(())
}

pub(super) fn tcp(mut local: TcpStream, dest: SocketAddr, route: &Route, stop: &RelayStop) -> io::Result<()> {
    let _local = stop.track(&local)?;
    let mut upstream = match &route.proxy {
        Some(proxy) => proxy.connect(route.interface, stop)?,
        None => tcp_socket(dest, route.interface, CONNECT_TIMEOUT)?,
    };
    let _upstream = stop.track(&upstream)?;
    if route.proxy.is_none() {
        if let Ok(source) = upstream.local_addr() {
            eprintln!("TCP direct {source} → {dest}");
        }
    }
    if let Some(proxy) = &route.proxy {
        match proxy.kind {
            ProxyKind::Socks5 => { socks(&mut upstream, 1, dest)?; }
            ProxyKind::Http => http_connect(&mut upstream, dest)?,
            ProxyKind::Https => {
                let connector = native_tls::TlsConnector::new().map_err(io::Error::other)?;
                let mut tls = connector.connect(&proxy.host, upstream)
                    .map_err(|error| invalid(format!("HTTPS proxy TLS handshake: {error}")))?;
                http_connect(&mut tls, dest)?;
                return pump_tls(local, tls, stop);
            }
        }
    }
    for socket in [&local, &upstream] {
        socket.set_read_timeout(Some(TCP_POLL))?;
        socket.set_write_timeout(Some(TCP_POLL))?;
    }
    let mut local_read = local.try_clone()?;
    let mut remote_write = upstream.try_clone()?;
    let (transmitted, received) = thread::scope(|scope| -> io::Result<_> {
        let outgoing = thread::Builder::new().spawn_scoped(scope, move || {
            let result = copy_tcp(&mut local_read, &mut remote_write, stop);
            let _ = remote_write.shutdown(Shutdown::Write);
            if result.is_err() { let _ = local_read.shutdown(Shutdown::Both); }
            result
        })?;
        let received = copy_tcp(&mut upstream, &mut local, stop);
        let _ = local.shutdown(Shutdown::Write);
        if received.is_err() {
            let _ = local.shutdown(Shutdown::Both);
            let _ = upstream.shutdown(Shutdown::Both);
        }
        let transmitted = outgoing.join().map_err(|_| io::Error::other("TCP worker stopped"))?;
        Ok((transmitted?, received?))
    })?;
    eprintln!("TCP {dest}: sent {transmitted} B / received {received} B");
    Ok(())
}

fn temporary(err: &io::Error) -> bool {
    matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted)
}

fn copy_tcp(source: &mut TcpStream, destination: &mut TcpStream, stop: &RelayStop) -> io::Result<u64> {
    let mut buffer = [0; 32768];
    let mut written = 0;
    while !stop.requested() {
        let size = match source.read(&mut buffer) {
            Ok(0) => break,
            Ok(size) => size,
            Err(error) if temporary(&error) => continue,
            Err(_) if stop.requested() => break,
            Err(error) => return Err(error),
        };
        let mut pending = &buffer[..size];
        while !pending.is_empty() && !stop.requested() {
            match destination.write(pending) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                Ok(size) => { written += size as u64; pending = &pending[size..]; }
                Err(error) if temporary(&error) => {}
                Err(_) if stop.requested() => break,
                Err(error) => return Err(error),
            }
        }
    }
    Ok(written)
}

fn pump_tls(mut local: TcpStream, mut tls: native_tls::TlsStream<TcpStream>, stop: &RelayStop) -> io::Result<()> {
    local.set_read_timeout(Some(POLL))?;
    local.set_write_timeout(Some(CONNECT_TIMEOUT))?;
    tls.get_ref().set_read_timeout(Some(POLL))?;
    let mut buffer = [0; 16384];
    let mut sending = true;
    while !stop.requested() {
        if sending {
            match local.read(&mut buffer) {
                Ok(0) => { tls.shutdown()?; sending = false; }
                Ok(n) => { tls.write_all(&buffer[..n])?; tls.flush()?; }
                Err(error) if temporary(&error) => {}
                Err(error) => return Err(error),
            }
        }
        match tls.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => local.write_all(&buffer[..n])?,
            Err(error) if temporary(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn associate(control: &mut TcpStream) -> io::Result<SocketAddr> {
    let peer = control.peer_addr()?;
    let any = if peer.is_ipv4() { IpAddr::V4(Ipv4Addr::UNSPECIFIED) } else { IpAddr::V6(Ipv6Addr::UNSPECIFIED) };
    let mut relay = socks(control, 3, SocketAddr::new(any, 0))?;
    if relay.port() == 0 { return Err(invalid("SOCKS5 returned a zero UDP relay port")); }
    if relay.ip().is_unspecified() { relay.set_ip(peer.ip()); }
    Ok(relay)
}

fn udp_socket(destination: SocketAddr, interface: Option<u32>) -> io::Result<UdpSocket> {
    let socket = socket(destination.is_ipv6(), true, interface)?;
    let any = if destination.is_ipv6() { "::" } else { "0.0.0.0" };
    socket.bind(&SocketAddr::new(any.parse().unwrap(), 0).into())?;
    socket.connect(&destination.into())?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

// Only run on explicit request. A successful UDP ASSOCIATE alone is not
// evidence that datagrams and their replies make the round trip.
pub(super) fn probe(proxy: &Proxy) -> String {
    let stop = RelayStop::default();
    let tcp = || -> io::Result<()> {
        let dest = SocketAddr::from(([1, 1, 1, 1], 443));
        let mut stream = proxy.connect(None, &stop)?;
        match proxy.kind {
            ProxyKind::Socks5 => socks(&mut stream, 1, dest).map(|_| ()),
            ProxyKind::Http => http_connect(&mut stream, dest),
            ProxyKind::Https => {
                let mut tls = native_tls::TlsConnector::new().map_err(io::Error::other)?
                    .connect(&proxy.host, stream).map_err(io::Error::other)?;
                http_connect(&mut tls, dest)
            }
        }
    };
    let udp = || -> io::Result<()> {
        let mut control = proxy.connect(None, &stop)?;
        let socket = udp_socket(associate(&mut control)?, None)?;
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(Duration::from_secs(4)))?;
        let dest = SocketAddr::from(([1, 1, 1, 1], 53));
        let mut query = vec![0, 0, 0];
        ip_bytes(dest, &mut query);
        let id = socket.local_addr()?.port().to_be_bytes();
        query.extend(id);
        query.extend_from_slice(b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01");
        socket.send(&query)?;
        let mut reply = [0; 2048];
        let n = socket.recv(&mut reply)?;
        if n < 22 || reply[..12] != query[..12] || reply[12] & 0x80 == 0 {
            return Err(invalid("Unexpected SOCKS5 DNS response"));
        }
        Ok(())
    };
    let describe = |result: io::Result<()>| match result {
        Ok(()) => "passed".to_string(),
        Err(error) => format!("failed ({error})"),
    };
    thread::scope(|scope| {
        let check = scope.spawn(tcp);
        let datagram = if proxy.kind == ProxyKind::Socks5 { describe(udp()) } else { "unsupported by HTTP CONNECT".into() };
        let stream = describe(check.join().unwrap_or_else(|_| Err(invalid("Probe stopped"))));
        format!("TCP CONNECT {stream}\nUDP round trip {datagram}")
    })
}

pub(super) fn udp(flow: Flow, route: Route, divert: Arc<Divert>, address: Address, queue: Receiver<Vec<u8>>, stop: &RelayStop) -> io::Result<()> {
    if stop.requested() { return Ok(()); }
    let (socket, control) = if let Some(proxy) = &route.proxy {
        let mut control = proxy.connect(route.interface, stop)?;
        let _handshake = stop.track(&control)?;
        let relay = associate(&mut control)?;
        control.set_nonblocking(true)?;
        (udp_socket(relay, route.interface)?, Some(control))
    } else {
        let socket = udp_socket(flow.dst, route.interface)?;
        if let Ok(source) = socket.local_addr() {
            eprintln!("UDP direct {source} → {}", flow.dst);
        }
        (socket, None)
    };
    let mut last_activity = Instant::now();
    let mut buffer = vec![0; 65536];
    let mut sent = 0u64;
    let mut received = 0u64;
    let mut totals = Instant::now();
    while !stop.requested() && last_activity.elapsed() < UDP_IDLE {
        let send = |payload: Vec<u8>| -> io::Result<u64> {
            if control.is_some() {
                let mut framed = vec![0, 0, 0];
                ip_bytes(flow.dst, &mut framed);
                framed.extend(&payload);
                socket.send(&framed)?;
            } else {
                socket.send(&payload)?;
            }
            Ok(payload.len() as u64)
        };
        match queue.recv_timeout(POLL) {
            Ok(payload) => {
                sent += send(payload)?;
                last_activity = Instant::now();
                for payload in queue.try_iter().take(31) { sent += send(payload)?; }
            }
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
            Err(RecvTimeoutError::Timeout) => {}
        }
        if let Some(control) = &control {
            match control.peek(&mut [0]) {
                Ok(_) => return Err(invalid("SOCKS5 UDP association closed or sent unexpected data")),
                Err(error) if temporary(&error) => {}
                Err(error) => return Err(error),
            }
        }
        for _ in 0..64 {
            let n = match socket.recv(&mut buffer) {
                Ok(n) => n,
                Err(error) if temporary(&error) => break,
                Err(error) => return Err(error),
            };
            let payload = if control.is_some() {
                if n < 4 || buffer[..3] != [0, 0, 0] || !matches!(buffer[3], 1 | 4) { continue; }
                let mut data = &buffer[4..n];
                if read_address(&mut data, buffer[3]).ok() != Some(flow.dst) { continue; }
                data
            } else { &buffer[..n] };
            if let Some(mut reply) = udp_reply(flow, payload) {
                divert.send(&mut reply, address, true)?;
                if received == 0 {
                    eprintln!("UDP {}: first reply ({} B)", flow.dst, payload.len());
                }
                received += payload.len() as u64;
                last_activity = Instant::now();
            }
        }
        if totals.elapsed() >= Duration::from_secs(5) {
            eprintln!("UDP {}: sent {sent} B / received {received} B", flow.dst);
            totals = Instant::now();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, sync::mpsc};

    #[test]
    fn profile_change_discards_old_proxy_failures_and_late_results() {
        let a = ("localhost".into(), 1080, None);
        let b = ("localhost".into(), 8080, Some(4));
        let mut health = ProxyHealth::default();
        health.activate([a.clone(), b.clone()].into_iter());
        assert!(health.update(&a, true));
        assert!(health.update(&b, true));
        health.activate([b.clone()].into_iter());
        assert_eq!(health.count(), 1);
        assert!(!health.update(&a, true));
        assert!(health.update(&b, false));
        assert_eq!(health.count(), 0);
    }

    #[test]
    fn proxy_falls_back_to_the_next_resolved_address() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let good = listener.local_addr().unwrap();
        let proxy = Proxy { kind: ProxyKind::Socks5, host: "localhost".into(),
            addresses: vec!["127.0.0.1:0".parse().unwrap(), good] };
        let stream = proxy.connect(None, &RelayStop::default()).unwrap();
        assert_eq!(stream.peer_addr().unwrap(), good);
    }

    #[test]
    fn stopping_closes_both_sides_of_an_active_tcp_relay() {
        let relay = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let destination = server.local_addr().unwrap();
        let mut client = TcpStream::connect(relay.local_addr().unwrap()).unwrap();
        let (accepted, _) = relay.accept().unwrap();
        let stop = Arc::new(RelayStop::default());
        let relay_stop = Arc::clone(&stop);
        let (done, completed) = mpsc::channel();
        let worker = thread::spawn(move || {
            let result = tcp(accepted, destination, &Route { interface: None, proxy: None }, &relay_stop);
            let _ = done.send(result);
        });
        let (mut upstream, _) = server.accept().unwrap();
        upstream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        client.write_all(b"test").unwrap();
        let mut payload = [0; 4];
        let received = upstream.read_exact(&mut payload);
        stop.request();
        assert!(completed.recv_timeout(Duration::from_secs(2)).is_ok());
        worker.join().unwrap();
        received.unwrap();
        assert_eq!(&payload, b"test");
        assert!(stop.tcp.lock().unwrap().is_empty());
    }
}
