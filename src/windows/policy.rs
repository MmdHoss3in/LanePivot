use super::{dns_cache, owners, packet::{Flow, Protocol}, relay::{Proxy, ProxyKind, Route}};
use crate::profile::{self, Action, AdapterSelection, Criteria, Host, Profile, RuleProtocol};
use std::{collections::{HashMap, HashSet}, error::Error, io, net::{IpAddr, SocketAddr, ToSocketAddrs}, sync::{Arc, RwLock}, time::Instant};

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Rule {
    pub name: String,
    criteria: Option<Criteria>,
    protocol: RuleProtocol,
    // None represents Block. A route without an adapter or proxy passes through Windows.
    pub route: Option<Route>,
    pub description: String,
}

impl Rule {
    pub fn legacy(name: &str, applications: &str, route: Route, description: String) -> Result<Self, String> {
        let criteria = profile::Rule {
            id: name.into(), name: name.into(), enabled: true, applications: applications.into(), hosts: "*".into(),
            ports: "*".into(), protocol: RuleProtocol::Both, action: Action::Direct, proxy: String::new(),
            proxy_id: None, adapter: AdapterSelection::Default,
        }.criteria()?;
        Ok(Self { name: name.into(), criteria: Some(criteria), protocol: RuleProtocol::Both, route: Some(route), description })
    }

    fn matches(&self, executable: &str, flow: Flow, dns: &DomainAddresses, masks: &DomainMasks, now: Instant) -> bool {
        if matches!((self.protocol, flow.protocol), (RuleProtocol::Tcp, Protocol::Udp) | (RuleProtocol::Udp, Protocol::Tcp)) {
            return false;
        }
        self.criteria.as_ref().is_none_or(|criteria| {
            criteria.matches_port(flow.dst.port()) && criteria.matches_application(executable)
                && (criteria.hosts.is_empty() || criteria.hosts.iter().any(|host| match host {
                    Host::Domain(domain) => dns.get(domain).is_some_and(|ips| ips.contains(&profile::normalize_ip(flow.dst.ip()))),
                    Host::DomainMask(mask) => masks.get(mask).and_then(|ips| ips.get(&profile::normalize_ip(flow.dst.ip())))
                        .is_some_and(|&expiry| expiry > now),
                    network => network.matches_ip(flow.dst.ip()),
                }))
        })
    }
}

type DomainAddresses = HashMap<String, HashSet<IpAddr>>;
type DomainMasks = HashMap<String, dns_cache::Addresses>;
pub(super) type SharedPolicy = Arc<RwLock<Policy>>;

#[derive(Clone)]
pub(crate) struct Policy {
    rules: Vec<Arc<Rule>>,
    default: Option<Arc<Rule>>,
    domains: DomainAddresses,
    masks: DomainMasks,
    local_proxies: Vec<SocketAddr>,
}

impl Policy {
    pub fn shared(self) -> SharedPolicy { Arc::new(RwLock::new(self)) }

    pub(super) fn legacy(rules: Vec<Arc<Rule>>) -> Self {
        let mut policy = Self { rules, default: None, domains: HashMap::new(), masks: HashMap::new(), local_proxies: Vec::new() };
        policy.cache_local_proxies();
        policy
    }

    pub fn compile(profile: &Profile, previous: Option<&Self>) -> Result<Self, String> {
        profile.validate()?;
        let mut policy = Self::legacy(Vec::new());
        let resolve_adapter = |selection: &AdapterSelection| -> Result<Option<u32>, String> {
            let alias = match selection {
                AdapterSelection::Default => return Ok(None),
                AdapterSelection::Primary => profile.adapter_order.first().ok_or("Select a primary adapter in Settings.")?,
                AdapterSelection::Named(alias) => alias,
            };
            owners::interface_index(alias).map(Some).map_err(|error| format!("Adapter '{alias}' is unavailable: {error}"))
        };
        for rule in profile.rules.iter().filter(|rule| rule.enabled) {
            let criteria = rule.criteria()?;
            for host in &criteria.hosts {
                match host {
                    Host::Domain(domain) => { policy.domains.entry(domain.clone()).or_insert_with(|| {
                        previous.and_then(|policy| policy.domains.get(domain)).cloned().unwrap_or_default()
                    }); }
                    Host::DomainMask(mask) => { policy.masks.entry(mask.clone()).or_insert_with(|| {
                        previous.and_then(|policy| policy.masks.get(mask)).cloned().unwrap_or_default()
                    }); }
                    _ => {}
                }
            }
            let compile_route = || -> Result<(Option<Route>, String), String> {
                if rule.action == Action::Block { return Ok((None, "Block".into())); }
                let interface = resolve_adapter(&rule.adapter)?;
                let route = if rule.action == Action::Proxy {
                    let proxy = parse_proxy(&rule.proxy).map_err(|error| error.to_string())?;
                    if interface.is_some() && profile::normalize_ip(proxy.address.ip()).is_loopback() {
                        return Err("Select Windows default for a local proxy.".into());
                    }
                    Route { interface, proxy: Some(proxy) }
                } else {
                    Route { interface, proxy: None }
                };
                let via = match &rule.adapter {
                    AdapterSelection::Default => "Windows default",
                    AdapterSelection::Primary => &profile.adapter_order[0],
                    AdapterSelection::Named(alias) => alias,
                };
                let action = if rule.action == Action::Proxy { rule.proxy.as_str() } else { "Direct" };
                Ok((Some(route), format!("{action} via {via}")))
            };
            let (route, description) = compile_route().map_err(|error| format!("{}: {error}", rule.name))?;
            policy.rules.push(Arc::new(Rule { name: rule.name.trim().into(), criteria: Some(criteria), protocol: rule.protocol, route, description }));
        }
        if profile.default_to_primary {
            policy.default = Some(Arc::new(Rule {
                name: "Primary adapter".into(),
                criteria: None,
                protocol: RuleProtocol::Both,
                route: Some(Route { interface: resolve_adapter(&AdapterSelection::Primary)?, proxy: None }),
                description: format!("Direct via {}", profile.adapter_order[0]),
            }));
        }
        policy.cache_local_proxies();
        Ok(policy)
    }

    fn cache_local_proxies(&mut self) {
        self.local_proxies = self.rules.iter().filter_map(|rule| {
            let proxy = rule.route.as_ref()?.proxy.as_ref()?;
            let ip = profile::normalize_ip(proxy.address.ip());
            ip.is_loopback().then(|| SocketAddr::new(ip, proxy.address.port()))
        }).collect();
        self.local_proxies.sort_unstable();
        self.local_proxies.dedup();
    }

    pub fn is_empty(&self) -> bool { self.rules.is_empty() && self.default.is_none() }

    #[cfg(test)]
    pub(super) fn select(&self, executable: &str, flow: Flow) -> Option<Arc<Rule>> {
        self.select_for_owner(executable, flow, |_| false)
    }

    pub(super) fn select_for_owner(&self, executable: &str, flow: Flow, mut is_local_proxy: impl FnMut(&[SocketAddr]) -> bool) -> Option<Arc<Rule>> {
        let executable = profile::normalize_path(executable);
        let now = Instant::now();
        let mut local_proxy = None;
        for rule in &self.rules {
            if !rule.matches(&executable, flow, &self.domains, &self.masks, now) { continue; }
            if let Some(proxy) = rule.route.as_ref().and_then(|route| route.proxy.as_ref()) {
                let same_endpoint = flow.dst.port() == proxy.address.port()
                    && profile::normalize_ip(flow.dst.ip()) == profile::normalize_ip(proxy.address.ip());
                if same_endpoint { continue; }
                if !self.local_proxies.is_empty() && *local_proxy.get_or_insert_with(|| is_local_proxy(&self.local_proxies)) { continue; }
            }
            return Some(Arc::clone(rule));
        }
        self.default.clone()
    }

    pub fn log(&self) {
        for rule in self.rules.iter().chain(self.default.iter()) {
            eprintln!("{} → {}", rule.name, rule.description);
            if rule.protocol != RuleProtocol::Tcp && rule.route.as_ref().and_then(|route| route.proxy.as_ref()).is_some_and(|proxy| proxy.kind != ProxyKind::Socks5) {
                eprintln!("{}: HTTP/HTTPS CONNECT is TCP-only. Matching UDP will be dropped.", rule.name);
            }
        }
    }

    pub fn resolve_domains(shared: &SharedPolicy) {
        let domains: Vec<_> = shared.read().unwrap().domains.keys().cloned().collect();
        for name in domains {
            if let Ok(addresses) = (name.as_str(), 0).to_socket_addrs() {
                let addresses: HashSet<_> = addresses.map(|address| profile::normalize_ip(address.ip())).collect();
                if !addresses.is_empty() {
                    if let Some(value) = shared.write().unwrap().domains.get_mut(&name) { *value = addresses; }
                    continue;
                }
            }
            if shared.read().unwrap().domains.get(&name).is_some_and(HashSet::is_empty) {
                eprintln!("DNS: {name} has no resolved IP addresses. Its hostname match is pending.");
            }
        }
    }

    pub fn refresh_domain_masks(shared: &SharedPolicy) -> io::Result<bool> {
        let masks: Vec<_> = shared.read().unwrap().masks.keys().cloned().collect();
        if masks.is_empty() { return Ok(false); }
        let entries = dns_cache::read(&masks)?;
        let mut current = shared.write().unwrap();
        for (mask, addresses) in entries {
            if let Some(existing) = current.masks.get_mut(&mask) { *existing = addresses; }
        }
        Ok(true)
    }
}

pub(super) fn parse_proxy(value: &str) -> Result<Proxy, Box<dyn Error>> {
    let (scheme, host, port) = profile::proxy_parts(value)?;
    let kind = match scheme {
        "socks5" => ProxyKind::Socks5,
        "http" => ProxyKind::Http,
        _ => ProxyKind::Https,
    };
    let address = (host, port).to_socket_addrs()?.next()
        .ok_or_else(|| io::Error::other("Proxy hostname has no IP address"))?;
    Ok(Proxy { kind, host: host.into(), address })
}
