mod divert;
mod dns_cache;
pub(super) mod metrics;
mod owners;
mod packet;
pub(super) mod policy;
mod relay;
mod services;
pub(crate) use divert::CaptureStop;

use self::{
    divert::Divert,
    owners::Owners,
    packet::{Flow, Packet, Protocol},
    policy::{parse_proxy, Policy, Rule, SharedPolicy},
    relay::{Proxy, ProxyKind, RelayStop, Route},
};
use std::{
    collections::HashMap,
    error::Error,
    ffi::OsString,
    io::{self, Write},
    net::{IpAddr, SocketAddr, TcpListener},
    path::PathBuf,
    sync::{mpsc::{self, SyncSender, TrySendError}, Arc, Mutex, OnceLock},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_DATA, ERROR_OPERATION_ABORTED},
    System::Console::{SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_C_EVENT},
};

const MAX_TCP: usize = 512;
const MAX_UDP: usize = 128;
const TCP_START_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_END_TIMEOUT: Duration = Duration::from_secs(60);

struct Binding {
    flow: Flow,
    sequence: u32,
    ingress: divert::Address,
    state: BindingState,
    rule: Arc<Rule>,
}

enum BindingState { Pending(Instant), Active, Closed(Instant) }

#[derive(Default)]
struct Bindings {
    by_flow: HashMap<Flow, u16>,
    by_port: HashMap<u16, Binding>,
    last_port: u16,
    live: usize,
}

impl Bindings {
    fn close(&mut self, port: u16) {
        if let Some(binding) = self.by_port.get_mut(&port) {
            if !matches!(binding.state, BindingState::Closed(_)) {
                binding.state = BindingState::Closed(Instant::now());
                self.live -= 1;
            }
        }
    }

    fn prune(&mut self, now: Instant) {
        self.by_port.retain(|port, binding| {
            let keep = match binding.state {
                BindingState::Pending(since) => now.duration_since(since) < TCP_START_TIMEOUT,
                BindingState::Closed(since) => now.duration_since(since) < TCP_END_TIMEOUT,
                BindingState::Active => true,
            };
            if !keep && matches!(binding.state, BindingState::Pending(_)) { self.live -= 1; }
            if !keep && self.by_flow.get(&binding.flow) == Some(port) { self.by_flow.remove(&binding.flow); }
            keep
        });
    }

    fn existing(&mut self, flow: Flow, sequence: Option<u32>) -> Option<u16> {
        let port = *self.by_flow.get(&flow)?;
        let binding = self.by_port.get(&port)?;
        if sequence.is_some_and(|seq| seq != binding.sequence) {
            self.by_flow.remove(&flow);
            return None;
        }
        Some(port)
    }

    fn insert(&mut self, flow: Flow, sequence: u32, ingress: divert::Address, rule: Arc<Rule>) -> Option<u16> {
        // Keep reverse mappings for late FINs without charging them to live sessions.
        if self.live >= MAX_TCP || self.by_port.len() >= 65536 - 20000 { return None; }
        self.live += 1;
        loop {
            self.last_port = if self.last_port < 20000 || self.last_port == u16::MAX {
                20000
            } else { self.last_port + 1 };
            if !self.by_port.contains_key(&self.last_port) { break; }
        }
        self.by_port.insert(self.last_port, Binding {
            flow, sequence, ingress, rule, state: BindingState::Pending(Instant::now()),
        });
        self.by_flow.insert(flow, self.last_port);
        Some(self.last_port)
    }

    fn claim(&mut self, peer: SocketAddr, local: SocketAddr) -> Option<(Flow, Arc<Rule>)> {
        let binding = self.by_port.get_mut(&peer.port())?;
        if binding.flow.dst.ip() != peer.ip() || binding.flow.src.ip() != local.ip() ||
            !matches!(binding.state, BindingState::Pending(_)) {
            return None;
        }
        binding.state = BindingState::Active;
        Some((binding.flow, Arc::clone(&binding.rule)))
    }
}

type SharedBindings = Arc<Mutex<Bindings>>;

fn tcp_workers(listener: TcpListener, bindings: SharedBindings, stop: Arc<RelayStop>, capture_stop: Arc<CaptureStop>) -> io::Result<JoinHandle<io::Result<()>>> {
    listener.set_nonblocking(true)?;
    thread::Builder::new().name("tcp-accept".into()).spawn(move || {
        let mut workers = Vec::new();
        let mut result = Ok(());
        while !stop.requested() {
            let socket = match listener.accept() {
                Ok((socket, _)) => socket,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(12));
                    continue;
                }
                Err(error) => { result = Err(error); break; }
            };
            if socket.set_nonblocking(false).is_err() { continue; }
            let (Ok(peer), Ok(local)) = (socket.peer_addr(), socket.local_addr()) else { continue; };
            let Some((flow, rule)) = bindings.lock().unwrap().claim(peer, local) else { continue; };
            let worker_bindings = Arc::clone(&bindings);
            let worker_stop = Arc::clone(&stop);
            workers.retain(|worker: &JoinHandle<()>| !worker.is_finished());
            let result = thread::Builder::new().spawn(move || {
                let route = rule.route.as_ref().expect("TCP binding has a relay route");
                if let Err(error) = relay::tcp(socket, flow.dst, route, &worker_stop) {
                    if !worker_stop.requested() { eprintln!("TCP {} {}: {error}", rule.name, flow.dst); }
                }
                worker_bindings.lock().unwrap().close(peer.port());
            });
            match result {
                Ok(worker) => workers.push(worker),
                Err(error) => {
                    eprintln!("TCP worker: {error}");
                    bindings.lock().unwrap().close(peer.port());
                }
            }
        }
        if result.is_err() { capture_stop.request(); stop.request(); }
        for worker in workers {
            if worker.join().is_err() && result.is_ok() { result = Err(io::Error::other("TCP relay worker panicked.")); }
        }
        result
    })
}

struct Settings {
    rules: Vec<Arc<Rule>>,
    dll: PathBuf,
}

#[derive(Clone, Copy)]
enum App {
    Discord,
    Edge,
}

impl App {
    fn label(self) -> &'static str {
        match self {
            Self::Discord => "Discord",
            Self::Edge => "Edge",
        }
    }

    fn images(self) -> &'static str {
        match self {
            Self::Discord => "Discord.exe; DiscordSystemHelper.exe",
            Self::Edge => "msedge.exe",
        }
    }
}

fn settings(args: Vec<OsString>) -> Result<Settings, Box<dyn Error>> {
    let mut args = args.into_iter();
    let mut interface = None;
    let mut mode = None;
    let mut dll = None;
    let mut test_edge = false;
    let mut edge_direct = None;
    while let Some(argument) = args.next() {
        match argument.to_str() {
            Some("--direct") if mode.is_none() => mode = Some(("direct".to_owned(), None)),
            Some("--test-edge") if !test_edge => test_edge = true,
            Some("--edge-direct") if edge_direct.is_none() => {
                let argument = args.next().ok_or("Missing Edge interface alias")?;
                edge_direct = Some(argument.into_string().map_err(|_| "Invalid Edge interface alias")?);
            }
            Some("--proxy") if mode.is_none() => {
                let argument = args.next().ok_or("Missing proxy URL")?;
                let value = argument.to_str().ok_or("Invalid proxy URL")?;
                mode = Some((value.to_owned(), Some(parse_proxy(value)?)));
            }
            Some("--interface") if interface.is_none() => {
                let argument = args.next().ok_or("Missing interface alias")?;
                let alias = argument.into_string().map_err(|_| "Invalid interface alias")?;
                let index = owners::interface_index(&alias)
                    .map_err(|error| io::Error::other(format!("Interface {alias}: {error}")))?;
                interface = Some((alias, index));
            }
            Some("--windivert-dll") if dll.is_none() => dll = Some(PathBuf::from(args.next().ok_or("Missing WinDivert DLL path")?)),
            _ => return Err("Invalid or duplicate option. Use lanepivot --help.".into()),
        }
    }
    let (mut label, proxy) = mode.ok_or("Specify either --direct or --proxy")?;
    if test_edge && proxy.is_some() {
        return Err("--test-edge requires --direct --interface <alias>".into());
    }
    if edge_direct.is_some() && (proxy.is_none() || test_edge) {
        return Err("--edge-direct requires a Discord --proxy rule".into());
    }
    if let Some((alias, _)) = &interface {
        if proxy.as_ref().is_some_and(Proxy::has_loopback) {
            return Err("A loopback proxy has no physical interface. Set its remote egress in the proxy client, or omit --interface.".into());
        }
        label.push_str(&format!(" via {alias}"));
    } else if proxy.is_none() {
        return Err("Specify --interface for direct routing".into());
    }
    let dll = match dll { Some(path) => path, None => crate::desktop_ipc::bundled_runtime()? };
    let app = if test_edge { App::Edge } else { App::Discord };
    let mut rules = vec![Arc::new(Rule::legacy(app.label(), app.images(),
        Route { interface: interface.map(|(_, index)| index), proxy }, label,
    )?)];
    if let Some(alias) = edge_direct {
        let index = owners::interface_index(&alias)
            .map_err(|error| io::Error::other(format!("Edge interface {alias}: {error}")))?;
        rules.push(Arc::new(Rule::legacy(App::Edge.label(), App::Edge.images(),
            Route { interface: Some(index), proxy: None }, format!("direct via {alias}"),
        )?));
    }
    Ok(Settings { rules, dll })
}

fn select_rule(policy: &SharedPolicy, owners: &mut Owners, flow: Flow) -> Option<Arc<Rule>> {
    if policy.read().unwrap().is_empty() { return None; }
    let pid = owners.pid(flow)?;
    if pid == std::process::id() { return None; }
    let executable = owners::image_path(pid)?;
    policy.read().unwrap().select_for_owner(&executable, flow, |endpoints| owners.is_local_proxy(pid, endpoints))
}

fn routed_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() { return false; }
    match ip {
        IpAddr::V4(ip) => !ip.is_broadcast() && !ip.is_link_local(),
        IpAddr::V6(ip) => !ip.is_unicast_link_local(),
    }
}

struct UdpBinding {
    finished: Arc<std::sync::atomic::AtomicU8>,
    rule: Arc<Rule>,
    queue: SyncSender<Vec<u8>>,
    last_send: Instant,
    retry_after: Option<Instant>,
}

static CONSOLE_STOP: OnceLock<Arc<CaptureStop>> = OnceLock::new();

unsafe extern "system" fn console_stop(event: u32) -> i32 {
    if matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        if let Some(stop) = CONSOLE_STOP.get() { stop.request(); }
        return 1;
    }
    0
}

pub fn run(args: Vec<OsString>) -> Result<(), Box<dyn Error>> {
    let settings = settings(args)?;
    let applications: Vec<_> = settings.rules.iter().map(|rule| rule.name.clone()).collect();
    let stop = CONSOLE_STOP.get_or_init(|| Arc::new(CaptureStop::default()));
    if unsafe { SetConsoleCtrlHandler(Some(console_stop), 1) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    capture(&settings.dll, Policy::legacy(settings.rules).shared(), &format!(
        "Open {} now. Press Ctrl+C to stop.", applications.join(" and ")
    ), stop)
}

pub(super) fn capture(dll: &std::path::Path, policy: SharedPolicy, ready: &str, stop: &Arc<CaptureStop>) -> Result<(), Box<dyn Error>> {
    if stop.requested() { return Ok(()); }
    let mut sockets = Vec::new();
    let mut ports = [0u16; 2];
    for (index, port) in ports.iter_mut().enumerate() {
        match relay::listener(index == 1) {
            Ok(listener) => {
                *port = listener.local_addr()?.port();
                sockets.push(listener);
            }
            Err(error) => eprintln!("IPv{} TCP relay unavailable: {error}. Matching redirected TCP will be blocked.", 4 + index * 2),
        }
    }
    if sockets.is_empty() { return Err("Cannot open either TCP relay. Check Windows networking and retry.".into()); }
    let [port4, port6] = ports;
    let filter = format!(
        "!impostor and !loopback and ((outbound and (tcp or udp)) or (inbound and tcp and ((ip and tcp.DstPort == {port4}) or (ipv6 and tcp.DstPort == {port6}))))"
    );
    eprintln!("WinDivert driver service before opening capture: {}.", services::driver_status());
    let divert = Arc::new(Divert::open(dll, &filter)?);
    if let Some((major, minor)) = divert.version() {
        eprintln!("WinDivertOpen succeeded (driver {major}.{minor}).");
    } else {
        eprintln!("WinDivertOpen succeeded (driver version unavailable).");
    }
    stop.attach(&divert);
    let bindings = Arc::new(Mutex::new(Bindings::default()));
    let relay_stop = Arc::new(RelayStop::default());
    let mut listeners = Vec::new();
    let mut udp_workers = Vec::new();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> io::Result<()> {
        for listener in sockets {
            listeners.push(tcp_workers(listener, Arc::clone(&bindings), Arc::clone(&relay_stop), Arc::clone(stop))?);
        }
        if !stop.requested() {
            policy.read().unwrap().log();
            eprintln!("{ready}");
        }
        capture_packets(&divert, &policy, &bindings, [port4, port6], stop, &relay_stop, &mut udp_workers)
    })).unwrap_or_else(|_| Err(io::Error::other("Packet capture panicked.")));

    eprintln!("WinDivert capture ended. Driver service before cleanup: {}.", services::driver_status());
    relay_stop.request();
    let mut relays = Ok(());
    for (index, listener) in listeners.into_iter().enumerate() {
        match listener.join() {
            Ok(Ok(())) => {}
            Ok(Err(error)) => relays = Err(io::Error::other(format!("TCP listener {}: {error}", index + 1))),
            Err(_) => relays = Err(io::Error::other("TCP listener panicked.")),
        }
    }
    for worker in udp_workers {
        if worker.join().is_err() && relays.is_ok() { relays = Err(io::Error::other("UDP relay worker panicked.")); }
    }
    let shutdown = stop.detach();
    if stop.requested() && shutdown.is_ok() { let _ = writeln!(io::stderr(), "WinDivertShutdown(RECV) succeeded."); }
    let closed = Arc::try_unwrap(divert).map_err(|remaining| {
        io::Error::other(format!("A relay still holds a WinDivert reference ({} handle owners).", Arc::strong_count(&remaining)))
    }).and_then(Divert::close);
    if closed.is_ok() {
        let _ = writeln!(io::stderr(), "WinDivertClose succeeded after relay cleanup. Driver service: {}.", services::driver_status());
    }
    result.and(relays).and(shutdown).and(closed).map_err(Into::into)
}

#[derive(Default)]
struct UdpDrops {
    totals: [u64; 3],
    reported: [u64; 3],
}

impl UdpDrops {
    fn flush(&mut self, mut output: impl Write) {
        if self.totals == self.reported { return; }
        let [capacity, full, unavailable] = self.totals;
        if writeln!(output, "UDP drops: {capacity} capacity, {full} queue full, {unavailable} unavailable").is_ok() {
            self.reported = self.totals;
        }
    }
}

impl Drop for UdpDrops {
    fn drop(&mut self) { self.flush(io::stderr()); }
}

fn capture_packets(
    divert: &Arc<Divert>, policy: &SharedPolicy, bindings: &SharedBindings, [port4, port6]: [u16; 2],
    stop: &CaptureStop, relay_stop: &Arc<RelayStop>, udp_workers: &mut Vec<JoinHandle<()>>,
) -> io::Result<()> {
    let mut owners = Owners::new();
    let mut packets = vec![0; 65576];
    let mut udp = HashMap::<Flow, UdpBinding>::new();
    let mut blocked_udp = HashMap::<Flow, Instant>::new();
    let mut drops = UdpDrops::default();
    let mut prune = Instant::now();
    let mut send_error = None;
    loop {
        if stop.shutdown_failed() { break; }
        let (size, address) = match divert.recv(&mut packets) {
            Ok(packet) => packet,
            Err(error) if stop.requested() && matches!(error.raw_os_error().map(|code| code as u32), Some(ERROR_NO_DATA | ERROR_OPERATION_ABORTED)) => break,
            Err(error) => return Err(divert::api_error("WinDivertRecv", error)),
        };
        // Do not bypass Proxy or Block rules for the final queued packets.
        if stop.requested() { continue; }
        let bytes = &mut packets[..size];
        let now = Instant::now();
        if now.duration_since(prune) >= Duration::from_secs(2) {
            bindings.lock().unwrap().prune(now);
            udp.retain(|_, entry| match entry.finished.load(std::sync::atomic::Ordering::Acquire) {
                0 => true,
                1 => now.duration_since(entry.last_send) < Duration::from_secs(2),
                _ => false,
            });
            drops.flush(io::stderr());
            blocked_udp.retain(|_, since| now.duration_since(*since) < Duration::from_secs(30));
            prune = now;
        }
        // The only inbound packets this handle captures target its private TCP
        // listeners. Relay packets reinjected by this handle bypass that filter.
        if !address.outbound() { continue; }
        let Some(packet) = Packet::parse(bytes) else {
            reinject(&divert, bytes, address, false, &mut send_error);
            continue;
        };
        let flow = packet.flow;
        let ipv6 = flow.src.is_ipv6();
        let relay_port = if ipv6 { port6 } else { port4 };
        if flow.protocol == Protocol::Tcp && relay_port != 0 && flow.src.port() == relay_port {
            let saved = bindings.lock().unwrap().by_port.get(&flow.dst.port()).and_then(|entry| {
                (entry.flow.src.ip() == flow.src.ip() && entry.flow.dst.ip() == flow.dst.ip())
                    .then_some((entry.flow, entry.ingress))
            });
            if let Some((saved, ingress)) = saved {
                packet.rewrite_tcp(bytes, saved.dst, saved.src);
                reinject(&divert, bytes, ingress, true, &mut send_error);
            }
            continue;
        }
        if !routed_ip(flow.dst.ip()) || matches!(flow.dst.port(), 67 | 68 | 546 | 547) && flow.protocol == Protocol::Udp {
            reinject(&divert, bytes, address, false, &mut send_error);
            continue;
        }
        if flow.protocol == Protocol::Tcp {
            let sequence = packet.new_tcp(bytes).then(|| packet.sequence(bytes));
            let tracked = bindings.lock().unwrap().existing(flow, sequence);
            let new_route = |sequence| select_rule(policy, &mut owners, flow)
                .map(|rule| (sequence, rule));
            let port = if tracked.is_some() {
                tracked
            } else if let Some((sequence, rule)) = sequence.and_then(new_route) {
                let Some(route) = &rule.route else {
                    eprintln!("TCP {} → {}: blocked", rule.name, flow.dst);
                    continue;
                };
                if route.interface.is_none() && route.proxy.is_none() {
                    reinject(&divert, bytes, address, false, &mut send_error);
                    continue;
                }
                if relay_port == 0 { continue; }
                eprintln!("TCP {} → {}", rule.name, flow.dst);
                let Some(port) = bindings.lock().unwrap().insert(flow, sequence, address.inbound(ipv6), rule) else {
                    eprintln!("TCP {}: relay capacity reached", flow.dst);
                    continue;
                };
                Some(port)
            } else { None };
            if let Some(port) = port {
                packet.rewrite_tcp(bytes, SocketAddr::new(flow.dst.ip(), port), SocketAddr::new(flow.src.ip(), relay_port));
                reinject(&divert, bytes, address.inbound(ipv6), true, &mut send_error);
            } else {
                reinject(&divert, bytes, address, false, &mut send_error);
            }
            continue;
        }
        let Some(rule) = select_rule(policy, &mut owners, flow) else {
            udp.remove(&flow);
            blocked_udp.remove(&flow);
            reinject(&divert, bytes, address, false, &mut send_error);
            continue;
        };
        if udp.get(&flow).is_some_and(|binding| {
            binding.rule != rule || binding.retry_after.map_or_else(
                || match binding.finished.load(std::sync::atomic::Ordering::Acquire) {
                    0 => false,
                    1 => now.duration_since(binding.last_send) >= Duration::from_secs(2),
                    _ => true,
                }, |retry| now >= retry)
        }) {
            udp.remove(&flow);
        }
        let route = rule.route.as_ref().filter(|route| route.proxy.as_ref().is_none_or(|proxy| proxy.kind == ProxyKind::Socks5));
        let Some(route) = route else {
            if !blocked_udp.contains_key(&flow) && blocked_udp.len() < MAX_UDP {
                blocked_udp.insert(flow, now);
                let reason = if rule.route.is_none() { "blocked" } else { "dropped (HTTP CONNECT)" };
                eprintln!("UDP {} → {}: {reason}", rule.name, flow.dst);
            }
            continue;
        };
        blocked_udp.remove(&flow);
        if route.interface.is_none() && route.proxy.is_none() {
            reinject(&divert, bytes, address, false, &mut send_error);
            continue;
        }
        if !udp.contains_key(&flow) {
            udp_workers.retain(|worker| !worker.is_finished());
            if udp.len() >= MAX_UDP {
                udp.retain(|_, entry| entry.finished.load(std::sync::atomic::Ordering::Acquire) == 0);
            }
            if udp.len() >= MAX_UDP || udp_workers.len() >= MAX_UDP { drops.totals[0] += 1; continue; }
            let (queue, receiver) = mpsc::sync_channel(64);
            let worker_route = route.clone();
            let worker_divert = Arc::clone(divert);
            let worker_stop = Arc::clone(relay_stop);
            let label = rule.name.clone();
            let finished = Arc::new(std::sync::atomic::AtomicU8::new(0));
            let done = finished.clone();
            let result = thread::Builder::new().spawn(move || {
                if let Err(error) = relay::udp(flow, worker_route, worker_divert, address.inbound(ipv6), receiver, &worker_stop) {
                    done.store(1, std::sync::atomic::Ordering::Release);
                    if !worker_stop.requested() { eprintln!("UDP {label} {}: {error}", flow.dst); }
                } else {
                    done.store(2, std::sync::atomic::Ordering::Release);
                }
            });
            match result {
                Ok(worker) => udp_workers.push(worker),
                Err(error) => { drops.totals[2] += 1; eprintln!("UDP worker: {error}"); continue; }
            }
            eprintln!("UDP {} → {}", rule.name, flow.dst);
            udp.insert(flow, UdpBinding {
                rule, queue, finished, last_send: now, retry_after: None,
            });
        }
        if let Some(entry) = udp.get_mut(&flow) {
            if entry.retry_after.is_some() { drops.totals[2] += 1; continue; }
            entry.last_send = now;
            let payload = bytes[packet.transport + 8..packet.end].to_vec();
            match entry.queue.try_send(payload) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => drops.totals[1] += 1,
                Err(TrySendError::Disconnected(_)) => {
                    drops.totals[2] += 1;
                    entry.retry_after = Some(now + Duration::from_secs(2));
                }
            }
        }
    }
    Ok(())
}

pub fn check_proxy(url: &str) -> Result<(), Box<dyn Error>> {
    let proxy = parse_proxy(url)?;
    println!("{}", relay::probe(&proxy));
    Ok(())
}

fn reinject(divert: &Divert, bytes: &mut [u8], address: divert::Address, modified: bool, last_error: &mut Option<Instant>) {
    if let Err(error) = divert.send(bytes, address, modified) {
        if last_error.is_none_or(|last| last.elapsed() >= Duration::from_secs(1)) {
            eprintln!("WinDivert send: {error}");
            *last_error = Some(Instant::now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn final_udp_report_includes_drops_since_last_periodic_report() {
        let mut counts = UdpDrops::default();
        let mut output = Vec::new();
        counts.totals[1] = 4;
        counts.flush(&mut output);
        counts.flush(&mut output);
        counts.totals[2] = 1;
        counts.flush(&mut output);
        let text = String::from_utf8(output).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert_eq!(text.lines().last(), Some("UDP drops: 0 capacity, 4 queue full, 1 unavailable"));
    }

    #[test]
    fn skips_proxy_rules_for_local_proxy_owners_and_matching_proxy_endpoints() {
        let proxy_rule = |name, endpoint| Arc::new(Rule::legacy(name, "*", Route {
            interface: None, proxy: Some(parse_proxy(endpoint).unwrap()),
        }, String::new()).unwrap());
        let local = proxy_rule("Local proxy", "socks5://127.0.0.1:10808");
        let remote = proxy_rule("Remote proxy", "socks5://203.0.113.1:1080");
        let direct = Arc::new(Rule::legacy("Direct fallback", "*", Route {
            interface: None, proxy: None,
        }, String::new()).unwrap());
        let local_first = Policy::legacy(vec![local.clone(), remote.clone(), direct.clone()]);
        let remote_first = Policy::legacy(vec![remote, local, direct]);
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            let mut flow = Flow { src: "192.0.2.2:40000".parse().unwrap(), dst: "203.0.113.8:443".parse().unwrap(), protocol };
            let mut checks = 0;
            let route = local_first.select_for_owner("proxy-core.exe", flow, |endpoints| {
                assert_eq!(endpoints, &["127.0.0.1:10808".parse::<SocketAddr>().unwrap()]);
                checks += 1;
                true
            }).unwrap();
            assert_eq!(route.name, "Direct fallback");
            assert_eq!(checks, 1);
            assert_eq!(local_first.select("browser.exe", flow).unwrap().name, "Local proxy");
            flow.dst = "203.0.113.1:1080".parse().unwrap();
            assert_eq!(remote_first.select("browser.exe", flow).unwrap().name, "Local proxy");
        }
    }

    #[test]
    fn closed_tcp_bindings_do_not_exhaust_the_live_budget() {
        let rule = Arc::new(Rule::legacy("A", "*", Route { interface: Some(5), proxy: None }, String::new()).unwrap());
        let mut table = Bindings::default();
        let flow = Flow { src: "192.0.2.2:40000".parse().unwrap(), dst: "203.0.113.8:443".parse().unwrap(), protocol: Protocol::Tcp };
        for i in 0..MAX_TCP {
            let flow = Flow { src: SocketAddr::new(flow.src.ip(), i as u16 + 40000), ..flow };
            table.insert(flow, 1, divert::Address::default(), rule.clone()).unwrap();
        }
        assert!(table.insert(flow, 2, divert::Address::default(), rule.clone()).is_none());
        table.close(20000);
        table.close(20000);
        assert!(table.insert(flow, 2, divert::Address::default(), rule).is_some());
        assert_eq!(table.live, MAX_TCP);
        table.prune(Instant::now() + TCP_END_TIMEOUT);
        assert_eq!(table.live, 0);
    }

    #[test]
    fn shared_tcp_listener_keeps_each_apps_route() {
        let discord = Arc::new(Rule::legacy(App::Discord.label(), App::Discord.images(),
            Route {
                interface: None,
                proxy: Some(parse_proxy("socks5://127.0.0.1:10808").unwrap()),
            },
            String::new(),
        ).unwrap());
        let edge = Arc::new(Rule::legacy(App::Edge.label(), App::Edge.images(),
            Route { interface: Some(5), proxy: None }, String::new(),
        ).unwrap());
        let policy = Policy::legacy(vec![Arc::clone(&discord), Arc::clone(&edge)]);
        let address: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let local: SocketAddr = "192.0.2.5:49000".parse().unwrap();
        let mut bindings = Bindings::default();
        let mut add = |name, port| {
            let flow = Flow {
                src: SocketAddr::new(local.ip(), port),
                dst: address,
                protocol: Protocol::Tcp,
            };
            assert!(policy.select("xray.exe", flow).is_none());
            let rule = policy.select(name, flow).unwrap();
            bindings.insert(flow, 1, divert::Address::default(), rule).unwrap()
        };
        let discord_port = add("DiscordSystemHelper.exe", 50001);
        let edge_port = add("MSEDGE.EXE", 50002);
        for (port, expected) in [(edge_port, &edge), (discord_port, &discord)] {
            let (_, actual) = bindings.claim(SocketAddr::new(address.ip(), port), local).unwrap();
            assert!(Arc::ptr_eq(&actual, expected));
        }
    }

    #[test]
    fn missing_adapter_blocks_only_its_matching_rule_and_pauses_metrics() {
        use crate::profile::{Action, AdapterSelection, Profile, Rule as UserRule, RuleProtocol};
        let alias = "LanePivot-test-absent-60fad763";
        let missing = UserRule {
            id: "1".into(), name: "Game".into(), enabled: true, applications: "game.exe".into(),
            hosts: "*".into(), ports: "*".into(), protocol: RuleProtocol::Both, action: Action::Direct,
            proxy: String::new(), proxy_id: None, adapter: AdapterSelection::Named(alias.into()),
        };
        let fallback = UserRule {
            id: "2".into(), name: "Others".into(), applications: "*".into(),
            adapter: AdapterSelection::Default, ..missing.clone()
        };
        let config = Profile { rules: vec![missing, fallback], adapter_order: vec![alias.into(), "missing-two".into()], ..Default::default() };
        let policy = Policy::compile(&config, None).unwrap();
        assert!(policy.needs_refresh());
        assert!(policy.metric_order(&config).is_empty());
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            let flow = Flow { src: "192.0.2.2:40000".parse().unwrap(), dst: "203.0.113.8:443".parse().unwrap(), protocol };
            assert!(policy.select("game.exe", flow).unwrap().route.is_none());
            assert!(policy.select("browser.exe", flow).unwrap().route.is_some());
        }
    }

    #[test]
    fn live_policy_matches_first_enabled_application_host_and_port() {
        use crate::profile::{Action, AdapterSelection, Profile, Rule as UserRule, RuleProtocol};
        let direct = UserRule {
            id: "local".into(), name: "Game".into(), enabled: true,
            applications: r#""C:\Apps\Example, Inc\game.exe"; helper.exe"#.into(),
            hosts: "203.0.113.0/24; 2001:db8::/32".into(),
            ports: "443; 9000-9010".into(), protocol: RuleProtocol::Both, action: Action::Direct,
            proxy: String::new(), proxy_id: None, adapter: AdapterSelection::Default,
        };
        let block = UserRule {
            id: "blocked".into(), name: "Block the rest".into(), applications: "*".into(),
            hosts: "*".into(), ports: "*".into(), action: Action::Block, ..direct.clone()
        };
        let config = Profile { rules: vec![direct, block], ..Default::default() };
        let shared = Policy::compile(&config, None).unwrap().shared();
        let flow = |dest: &str| Flow {
            src: "192.0.2.2:40000".parse().unwrap(), dst: dest.parse().unwrap(), protocol: Protocol::Udp,
        };
        let exe = r"c:\apps\example, inc\GAME.EXE";
        assert!(shared.read().unwrap().select(exe, flow("203.0.113.7:9001")).unwrap().route.is_some());
        assert!(shared.read().unwrap().select("helper.exe", flow("[2001:db8::42]:443")).unwrap().route.is_some());
        assert!(shared.read().unwrap().select("game.exe", flow("203.0.113.7:443")).unwrap().route.is_none());
        assert!(shared.read().unwrap().select(exe, flow("203.0.113.7:9002")).unwrap().route.is_some());
        assert!(shared.read().unwrap().select(exe, flow("203.0.113.7:80")).unwrap().route.is_none());
        let mut reordered = config;
        reordered.rules.swap(0, 1);
        *shared.write().unwrap() = Policy::compile(&reordered, None).unwrap();
        assert!(shared.read().unwrap().select(exe, flow("203.0.113.7:443")).unwrap().route.is_none());
        reordered.rules[0].enabled = false;
        *shared.write().unwrap() = Policy::compile(&reordered, None).unwrap();
        assert!(shared.read().unwrap().select(exe, flow("203.0.113.7:443")).unwrap().route.is_some());
    }

    #[test]
    fn empty_hosts_and_ports_match_the_same_flows_as_asterisks() {
        use crate::profile::{Action, AdapterSelection, Profile, Rule as UserRule, RuleProtocol};
        let mut rule = UserRule {
            id: "rule".into(), name: "Discord".into(), enabled: true, applications: "Discord.exe".into(),
            hosts: "  ".into(), ports: String::new(), protocol: RuleProtocol::Both,
            action: Action::Block, proxy: String::new(), proxy_id: None, adapter: AdapterSelection::Default,
        };
        let blank = Policy::compile(&Profile { rules: vec![rule.clone()], ..Profile::default() }, None).unwrap();
        rule.hosts = "*".into();
        rule.ports = "*".into();
        let any = Policy::compile(&Profile { rules: vec![rule], ..Profile::default() }, None).unwrap();
        for flow in [
            Flow { src: "192.0.2.2:40000".parse().unwrap(), dst: "203.0.113.8:443".parse().unwrap(), protocol: Protocol::Tcp },
            Flow { src: "192.0.2.2:40001".parse().unwrap(), dst: "198.51.100.10:19314".parse().unwrap(), protocol: Protocol::Udp },
        ] {
            assert!(blank.select("Discord.exe", flow).is_some());
            assert_eq!(blank.select("Discord.exe", flow), any.select("Discord.exe", flow));
            assert!(blank.select("other.exe", flow).is_none());
        }
    }
}
