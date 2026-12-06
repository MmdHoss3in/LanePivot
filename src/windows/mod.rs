mod divert;
mod dns_cache;
pub(super) mod metrics;
mod owners;
mod packet;
pub(super) mod policy;
mod relay;

use self::{
    divert::Divert,
    owners::Owners,
    packet::{Flow, Packet, Protocol},
    policy::{parse_proxy, Policy, Rule, SharedPolicy},
    relay::{ProxyKind, Route},
};
use std::{
    collections::HashMap,
    error::Error,
    ffi::OsString,
    io,
    net::{IpAddr, SocketAddr, TcpListener},
    path::PathBuf,
    sync::{mpsc::{self, SyncSender, TrySendError}, Arc, Mutex},
    thread,
    time::{Duration, Instant},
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
}

impl Bindings {
    fn prune(&mut self, now: Instant) {
        self.by_port.retain(|port, binding| {
            let keep = match binding.state {
                BindingState::Pending(since) => now.duration_since(since) < TCP_START_TIMEOUT,
                BindingState::Closed(since) => now.duration_since(since) < TCP_END_TIMEOUT,
                BindingState::Active => true,
            };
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
        if self.by_port.len() >= MAX_TCP { return None; }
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

fn tcp_workers(listener: TcpListener, bindings: SharedBindings) -> io::Result<()> {
    thread::Builder::new().name("tcp-accept".into()).spawn(move || {
        for incoming in listener.incoming() {
            let socket = match incoming {
                Ok(socket) => socket,
                Err(error) => { eprintln!("TCP listener: {error}"); break; }
            };
            let (Ok(peer), Ok(local)) = (socket.peer_addr(), socket.local_addr()) else { continue; };
            let Some((flow, rule)) = bindings.lock().unwrap().claim(peer, local) else { continue; };
            let worker_bindings = Arc::clone(&bindings);
            let result = thread::Builder::new().spawn(move || {
                let route = rule.route.as_ref().expect("TCP binding has a relay route");
                if let Err(error) = relay::tcp(socket, flow.dst, route) {
                    eprintln!("TCP {} {}: {error}", rule.name, flow.dst);
                }
                if let Some(binding) = worker_bindings.lock().unwrap().by_port.get_mut(&peer.port()) {
                    binding.state = BindingState::Closed(Instant::now());
                }
            });
            if let Err(error) = result {
                eprintln!("TCP worker: {error}");
                if let Some(binding) = bindings.lock().unwrap().by_port.get_mut(&peer.port()) {
                    binding.state = BindingState::Closed(Instant::now());
                }
            }
        }
    })?;
    Ok(())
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
        if proxy.as_ref().is_some_and(|proxy| proxy.address.ip().is_loopback()) {
            return Err("A loopback proxy has no physical interface. Set its remote egress in the proxy client, or omit --interface.".into());
        }
        label.push_str(&format!(" via {alias}"));
    } else if proxy.is_none() {
        return Err("Specify --interface for direct routing".into());
    }
    let dll = dll.unwrap_or_else(|| PathBuf::from(r"C:\Program Files\ProxyBridge\WinDivert.dll"));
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
    rule: Arc<Rule>,
    queue: SyncSender<Vec<u8>>,
    last_send: Instant,
    retry_after: Option<Instant>,
}

pub fn run(args: Vec<OsString>) -> Result<(), Box<dyn Error>> {
    let settings = settings(args)?;
    let applications: Vec<_> = settings.rules.iter().map(|rule| rule.name.clone()).collect();
    capture(&settings.dll, Policy::legacy(settings.rules).shared(), &format!(
        "Open {} now. Press Ctrl+C to stop.", applications.join(" and ")
    ))
}

pub(super) fn capture(dll: &std::path::Path, policy: SharedPolicy, ready: &str) -> Result<(), Box<dyn Error>> {
    let listener4 = relay::listener(false)?;
    let listener6 = relay::listener(true)?;
    let (port4, port6) = (listener4.local_addr()?.port(), listener6.local_addr()?.port());
    let filter = format!(
        "!impostor and !loopback and ((outbound and (tcp or udp)) or (inbound and tcp and ((ip and tcp.DstPort == {port4}) or (ipv6 and tcp.DstPort == {port6}))))"
    );
    let divert = Arc::new(Divert::open(dll, &filter).map_err(|error|
        io::Error::other(format!("WinDivert at {}: {error}. Run from an Administrator terminal.", dll.display()))
    )?);
    let bindings = Arc::new(Mutex::new(Bindings::default()));
    tcp_workers(listener4, Arc::clone(&bindings))?;
    tcp_workers(listener6, Arc::clone(&bindings))?;
    policy.read().unwrap().log();
    eprintln!("{ready}");
    let mut owners = Owners::new();
    let mut packets = vec![0; 65576];
    let mut udp = HashMap::<Flow, UdpBinding>::new();
    let mut blocked_udp = HashMap::<Flow, Instant>::new();
    let mut prune = Instant::now();
    let mut send_error = None;
    loop {
        let (size, address) = divert.recv(&mut packets)?;
        let bytes = &mut packets[..size];
        let now = Instant::now();
        if now.duration_since(prune) >= Duration::from_secs(2) {
            bindings.lock().unwrap().prune(now);
            udp.retain(|_, entry| now.duration_since(entry.last_send) < Duration::from_secs(125));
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
        if flow.protocol == Protocol::Tcp && flow.src.port() == relay_port {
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
            let new_route = |sequence| select_rule(&policy, &mut owners, flow)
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
        let Some(rule) = select_rule(&policy, &mut owners, flow) else {
            udp.remove(&flow);
            blocked_udp.remove(&flow);
            reinject(&divert, bytes, address, false, &mut send_error);
            continue;
        };
        if udp.get(&flow).is_some_and(|binding| {
            binding.rule != rule || binding.retry_after.is_some_and(|retry| now >= retry)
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
            if udp.len() >= MAX_UDP { continue; }
            let (queue, receiver) = mpsc::sync_channel(64);
            let worker_route = route.clone();
            let worker_divert = Arc::clone(&divert);
            let label = rule.name.clone();
            let result = thread::Builder::new().spawn(move || {
                if let Err(error) = relay::udp(flow, worker_route, worker_divert, address.inbound(ipv6), receiver) {
                    eprintln!("UDP {label} {}: {error}", flow.dst);
                }
            });
            if let Err(error) = result {
                eprintln!("UDP worker: {error}");
                continue;
            }
            eprintln!("UDP {} → {}", rule.name, flow.dst);
            udp.insert(flow, UdpBinding {
                rule, queue, last_send: now, retry_after: None,
            });
        }
        if let Some(entry) = udp.get_mut(&flow) {
            if entry.retry_after.is_some() { continue; }
            entry.last_send = now;
            let payload = bytes[packet.transport + 8..packet.end].to_vec();
            if let Err(TrySendError::Disconnected(_)) = entry.queue.try_send(payload) {
                entry.retry_after = Some(now + Duration::from_secs(2));
            }
        }
    }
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
