use super::{divert::{Address, Divert}, packet::{udp_reply, Flow}};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket},
    os::windows::io::AsRawSocket,
    sync::{mpsc::{Receiver, RecvTimeoutError}, Arc},
    thread,
    time::{Duration, Instant},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const UDP_IDLE: Duration = Duration::from_secs(120);
const POLL: Duration = Duration::from_millis(12);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyKind { Socks5, Http, Https }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proxy {
    pub kind: ProxyKind,
    pub host: String,
    pub address: SocketAddr,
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

fn tcp_socket(address: SocketAddr, interface: Option<u32>) -> io::Result<TcpStream> {
    let socket = socket(address.is_ipv6(), false, interface)?;
    socket.connect_timeout(&address.into(), CONNECT_TIMEOUT)?;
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

pub fn tcp(mut local: TcpStream, dest: SocketAddr, route: &Route) -> io::Result<()> {
    let mut upstream = tcp_socket(route.proxy.as_ref().map_or(dest, |proxy| proxy.address), route.interface)?;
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
                return pump_tls(local, tls);
            }
        }
    }
    upstream.set_read_timeout(None)?;
    upstream.set_write_timeout(None)?;
    let mut local_read = local.try_clone()?;
    let mut remote_write = upstream.try_clone()?;
    let outgoing = thread::Builder::new().spawn(move || {
        let result = io::copy(&mut local_read, &mut remote_write);
        let _ = remote_write.shutdown(Shutdown::Write);
        if result.is_err() { let _ = local_read.shutdown(Shutdown::Both); }
        result
    })?;
    let received = io::copy(&mut upstream, &mut local);
    let _ = local.shutdown(Shutdown::Write);
    if received.is_err() {
        let _ = local.shutdown(Shutdown::Both);
        let _ = upstream.shutdown(Shutdown::Both);
    }
    let transmitted = outgoing.join().map_err(|_| io::Error::other("TCP worker stopped"))?;
    eprintln!("TCP {dest}: sent {} B / received {} B", transmitted?, received?);
    Ok(())
}

fn temporary(err: &io::Error) -> bool {
    matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted)
}

fn pump_tls(mut local: TcpStream, mut tls: native_tls::TlsStream<TcpStream>) -> io::Result<()> {
    local.set_read_timeout(Some(POLL))?;
    local.set_write_timeout(Some(CONNECT_TIMEOUT))?;
    tls.get_ref().set_read_timeout(Some(POLL))?;
    let mut buffer = [0; 16384];
    let mut sending = true;
    loop {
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
}

fn udp_socket(destination: SocketAddr, interface: Option<u32>) -> io::Result<UdpSocket> {
    let socket = socket(destination.is_ipv6(), true, interface)?;
    let any = if destination.is_ipv6() { "::" } else { "0.0.0.0" };
    socket.bind(&SocketAddr::new(any.parse().unwrap(), 0).into())?;
    socket.connect(&destination.into())?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

pub fn udp(flow: Flow, route: Route, divert: Arc<Divert>, address: Address, queue: Receiver<Vec<u8>>) -> io::Result<()> {
    let (socket, control) = if let Some(proxy) = &route.proxy {
        let mut control = tcp_socket(proxy.address, route.interface)?;
        let mut relay = socks(&mut control, 3, SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0))?;
        if relay.port() == 0 { return Err(invalid("SOCKS5 returned a zero UDP relay port")); }
        if relay.ip().is_unspecified() { relay.set_ip(proxy.address.ip()); }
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
    while last_activity.elapsed() < UDP_IDLE {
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
