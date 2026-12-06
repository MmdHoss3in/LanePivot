use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::IpAddr, path::Path};

pub const MAX_PROFILE_BYTES: usize = 256 * 1024;
pub const START: u8 = b'R';
pub const UPDATE: u8 = b'U';
pub const STOP: u8 = b'S';
pub const READY: &str = "\x1eLanePivot ready";
pub const STOPPED: &str = "\x1eLanePivot stopped";
pub const APPLIED: &str = "\x1eLanePivot applied";
pub const REJECTED: &str = "\x1eLanePivot rejected: ";

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum AdapterSelection {
    #[default]
    Default,
    Primary,
    Named(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action { Proxy, Direct, Block }

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleProtocol { #[default] Both, Tcp, Udp }

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub applications: String,
    pub hosts: String,
    pub ports: String,
    #[serde(default)]
    pub protocol: RuleProtocol,
    pub action: Action,
    pub proxy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_id: Option<String>,
    pub adapter: AdapterSelection,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub rules: Vec<Rule>,
    pub adapter_order: Vec<String>,
    pub default_to_primary: bool,
    pub minimize_to_tray: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Legacy {
    discord: bool,
    proxy: String,
    edge: bool,
    adapter: String,
}

impl Default for Profile {
    fn default() -> Self {
        Self { rules: Vec::new(), adapter_order: Vec::new(), default_to_primary: false, minimize_to_tray: true }
    }
}

impl Profile {
    pub fn from_settings(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Stored { Current(Profile), Legacy(Legacy) }
        Ok(match serde_json::from_slice(bytes)? {
            Stored::Current(profile) => profile,
            Stored::Legacy(old) => {
                let mut profile = Self::default();
                if old.discord {
                    profile.rules.push(Rule {
                        id: "legacy-discord".into(), name: "Discord".into(), enabled: true,
                        applications: "Discord.exe; DiscordSystemHelper.exe".into(), hosts: "*".into(),
                        ports: "*".into(), protocol: RuleProtocol::Both, action: Action::Proxy, proxy: old.proxy,
                        proxy_id: None, adapter: AdapterSelection::Default,
                    });
                }
                if old.edge {
                    profile.rules.push(Rule {
                        id: "legacy-edge".into(), name: "Microsoft Edge".into(), enabled: true,
                        applications: "msedge.exe".into(), hosts: "*".into(), ports: "*".into(),
                        protocol: RuleProtocol::Both, action: Action::Direct, proxy: String::new(),
                        proxy_id: None, adapter: if old.adapter.is_empty() { AdapterSelection::Default } else { AdapterSelection::Named(old.adapter) },
                    });
                }
                profile
            }
        })
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.rules.len() > 200 || self.adapter_order.len() > 128 {
            return Err("The profile allows up to 200 rules and 128 adapters.".into());
        }
        let mut names = HashSet::new();
        for alias in &self.adapter_order {
            check_text(alias, 256, "Adapter name")?;
            if !names.insert(alias.to_lowercase()) { return Err("Each adapter can appear only once.".into()); }
        }
        if self.default_to_primary && self.adapter_order.is_empty() {
            return Err("Select a primary adapter before routing unmatched traffic through it.".into());
        }
        let mut ids = HashSet::new();
        for rule in &self.rules {
            check_text(&rule.id, 64, "Rule ID")?;
            if !ids.insert(&rule.id) { return Err("Each rule must have a unique ID.".into()); }
            rule.criteria().map_err(|error| format!("{}: {error}", rule.name.trim()))?;
            if rule.action == Action::Block { continue; }
            if let AdapterSelection::Named(alias) = &rule.adapter { check_text(alias, 256, "Adapter name")?; }
            if rule.adapter == AdapterSelection::Primary && self.adapter_order.is_empty() {
                return Err(format!("{}: Select a primary adapter in Settings.", rule.name));
            }
            if rule.action == Action::Proxy {
                let (_, host, _) = proxy_parts(&rule.proxy).map_err(|error| format!("{}: {error}", rule.name))?;
                if rule.adapter != AdapterSelection::Default &&
                    (host.eq_ignore_ascii_case("localhost") || host.parse::<IpAddr>().is_ok_and(|ip| normalize_ip(ip).is_loopback())) {
                    return Err(format!("{}: Select Windows default for a local proxy. Its own process controls internet egress.", rule.name));
                }
            }
        }
        Ok(())
    }
}

pub fn proxy_parts(url: &str) -> Result<(&str, &str, u16), String> {
    check_text(url, 512, "Proxy address")?;
    let (scheme, address) = url.split_once("://").unwrap_or_default();
    let (raw_host, port) = address.rsplit_once(':').unwrap_or_default();
    let host = raw_host.strip_prefix('[').and_then(|host| host.strip_suffix(']')).unwrap_or(raw_host);
    if matches!(scheme, "socks5" | "http" | "https") &&
        (host.parse::<IpAddr>().is_ok() || is_domain(host)) {
        if let Ok(port) = parse_port(port) { return Ok((scheme, host, port)); }
    }
    Err("Enter a SOCKS5, HTTP or HTTPS proxy URL with a host and port.".into())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    Network(IpAddr, u8),
    Range(IpAddr, IpAddr),
    Ipv4Mask(String),
    Domain(String),
    DomainMask(String),
}

impl Host {
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        match (self, normalize_ip(ip)) {
            (Self::Network(IpAddr::V4(network), bits), IpAddr::V4(ip)) =>
                *bits == 0 || (u32::from(*network) ^ u32::from(ip)).leading_zeros() >= u32::from(*bits),
            (Self::Network(IpAddr::V6(network), bits), IpAddr::V6(ip)) =>
                *bits == 0 || (u128::from(*network) ^ u128::from(ip)).leading_zeros() >= u32::from(*bits),
            (Self::Range(first, last), ip) => first.is_ipv4() == ip.is_ipv4() && *first <= ip && ip <= *last,
            (Self::Ipv4Mask(pattern), IpAddr::V4(ip)) => pattern.split('.').zip(ip.octets()).all(|(part, octet)| {
                if part.contains(['*', '?']) { wildcard_match(part, &octet.to_string()) }
                else { part.parse::<u8>().is_ok_and(|value| value == octet) }
            }),
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Criteria {
    applications: Vec<String>,
    pub hosts: Vec<Host>,
    ports: Vec<(u16, u16)>,
}

impl Criteria {
    pub fn matches_application(&self, executable: &str) -> bool {
        let filename = executable.rsplit('\\').next().unwrap_or(executable);
        self.applications.is_empty() || self.applications.iter().any(|app| {
            wildcard_match(app, if app.contains('\\') { executable } else { filename })
        })
    }

    pub fn matches_port(&self, port: u16) -> bool {
        self.ports.is_empty() || self.ports.iter().any(|&(first, last)| (first..=last).contains(&port))
    }
}

impl Rule {
    pub fn criteria(&self) -> Result<Criteria, String> {
        check_text(&self.name, 100, "Rule name")?;
        let applications = application_items(&self.applications)?.into_iter().map(|value| {
            let normalized = normalize_path(value);
            if (!normalized.ends_with(".exe") && !normalized.contains(['*', '?'])) || normalized.contains(['"', '<', '>', '|']) ||
                (normalized.contains('\\') && !Path::new(&normalized).is_absolute()) {
                return Err("Use an .exe filename, absolute executable path or wildcard mask.".to_owned());
            }
            Ok(normalized)
        }).collect::<Result<_, _>>()?;
        let hosts = split(&self.hosts, "Target hosts")?.into_iter().map(parse_host).collect::<Result<_, _>>()?;
        let ports = split(&self.ports, "Target ports")?.into_iter().map(|value| {
            let (start, end) = value.split_once('-').unwrap_or((value, value));
            let (start, end) = (parse_port(start.trim())?, parse_port(end.trim())?);
            if end < start { return Err(format!("Invalid port range: {value}")); }
            Ok((start, end))
        }).collect::<Result<_, _>>()?;
        Ok(Criteria { applications, hosts, ports })
    }
}

pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip { IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4), _ => ip }
}

pub fn normalize_path(value: &str) -> String {
    let path = value.replace('/', "\\");
    if let Some(unc) = path.strip_prefix(r"\\?\UNC\") { format!(r"\\{unc}").to_lowercase() }
    else { path.strip_prefix(r"\\?\").unwrap_or(&path).to_lowercase() }
}

fn split<'a>(value: &'a str, label: &str) -> Result<Vec<&'a str>, String> {
    split_items(value, label, false)
}

pub fn application_items(value: &str) -> Result<Vec<&str>, String> {
    split_items(value, "Applications", true)
}

fn split_items<'a>(value: &'a str, label: &str, allow_quotes: bool) -> Result<Vec<&'a str>, String> {
    if value.len() > 8192 || value.chars().any(|character| character.is_control() && character != '\n' && character != '\r') {
        return Err(format!("{label} is invalid or too long."));
    }
    let mut quoted = false;
    let fields: Vec<_> = value.split(|character| {
        if allow_quotes && character == '"' { quoted = !quoted; }
        !quoted && matches!(character, ';' | ',' | '\n')
    }).map(str::trim).filter(|part| !part.is_empty()).map(|part| {
        if allow_quotes { part.strip_prefix('"').and_then(|part| part.strip_suffix('"')).unwrap_or(part) } else { part }
    }).collect();
    if quoted { return Err(format!("{label} contains an unclosed quote.")); }
    if fields.len() > 64 || (fields.len() > 1 && fields.contains(&"*")) {
        return Err(format!("{label} accepts up to 64 entries or a single *."));
    }
    if fields.is_empty() || fields == ["*"] { Ok(Vec::new()) } else { Ok(fields) }
}

fn check_text(value: &str, limit: usize, label: &str) -> Result<(), String> {
    if value.trim().is_empty() || value.len() > limit || value.chars().any(char::is_control) {
        return Err(format!("{label} is required and must be at most {limit} bytes."));
    }
    Ok(())
}

fn parse_port(value: &str) -> Result<u16, String> {
    value.parse::<u16>().ok().filter(|port| *port > 0).ok_or_else(|| format!("Invalid port: {value}"))
}

fn parse_host(value: &str) -> Result<Host, String> {
    if let Some((address, prefix)) = value.split_once('/') {
        if let (Ok(ip), Ok(bits)) = (address.parse::<IpAddr>(), prefix.parse::<u8>()) {
            if bits <= if ip.is_ipv4() { 32 } else { 128 } {
                return Ok(Host::Network(ip, bits));
            }
        }
    } else if let Ok(ip) = value.parse::<IpAddr>().map(normalize_ip) {
        return Ok(Host::Network(ip, if ip.is_ipv4() { 32 } else { 128 }));
    } else if let Some((first, last)) = value.split_once('-').and_then(|(first, last)| {
        Some((normalize_ip(first.trim().parse().ok()?), normalize_ip(last.trim().parse().ok()?)))
    }) {
        if first.is_ipv4() == last.is_ipv4() && first <= last { return Ok(Host::Range(first, last)); }
    } else if value.contains(['*', '?']) && value.split('.').count() == 4 &&
        value.split('.').all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'*' | b'?')) &&
            (part.contains(['*', '?']) || part.parse::<u8>().is_ok())) {
        return Ok(Host::Ipv4Mask(value.into()));
    } else if is_domain(value) {
        return Ok(Host::Domain(value.trim_end_matches('.').to_ascii_lowercase()));
    }
    if value.contains(['*', '?']) {
        let literal = value.replace(['*', '?'], "x");
        if is_domain(&literal) && literal.trim_end_matches('.').contains('.') {
            return Ok(Host::DomainMask(value.trim_end_matches('.').to_ascii_lowercase()));
        }
    }
    Err(format!("Use a hostname, IP address or range: {value}"))
}

pub fn wildcard_match(pattern: &str, value: &str) -> bool {
    if !pattern.contains(['*', '?']) { return pattern == value; }
    let mut pattern = pattern.chars();
    let mut value = value.chars();
    let mut last_star = None;
    loop {
        let prior = value.clone();
        let Some(character) = value.next() else { return pattern.all(|item| item == '*'); };
        match pattern.next() {
            Some('*') => {
                last_star = Some((pattern.clone(), prior.clone()));
                value = prior;
            }
            Some('?') => {}
            Some(item) if item == character => {}
            _ => {
                let Some((after_star, skipped)) = &mut last_star else { return false; };
                if skipped.next().is_none() { return false; }
                pattern = after_star.clone();
                value = skipped.clone();
            }
        }
    }
}

fn is_domain(value: &str) -> bool {
    let value = value.strip_suffix('.').unwrap_or(value);
    value.len() <= 253 && value.split('.').all(|label|
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-') &&
        label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'))
}
