use crate::profile::{self, Action, AdapterSelection, Profile, Rule, RuleProtocol};
use serde::{Deserialize, Serialize};
use std::{
    env, fs::{self, File}, io::Read, net::{IpAddr, Ipv6Addr}, path::{Path, PathBuf}, ptr::null_mut,
};
use windows_sys::{
    core::GUID,
    Win32::{
        NetworkManagement::{IpHelper::{ConvertInterfaceGuidToLuid, ConvertInterfaceLuidToAlias}, Ndis::NET_LUID_LH},
        System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ},
    },
};

const MAX_IMPORT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Source { Proxifier, ProxyBridge }

#[derive(Serialize)]
pub(crate) struct SavedProfile {
    pub id: String,
    name: String,
    selected: bool,
}

impl Source {
    fn extension(self) -> &'static str {
        match self { Self::Proxifier => "ppx", Self::ProxyBridge => "pbprofile" }
    }
}

pub(crate) fn saved_profiles(roaming: &Path, source: Source) -> Vec<SavedProfile> {
    let (active, folders) = match source {
        Source::Proxifier => (proxifier_active(), vec![roaming.join("Proxifier4/Profiles"), roaming.join("Proxifier/Profiles")]),
        Source::ProxyBridge => {
            #[derive(Deserialize)]
            #[serde(rename_all = "PascalCase")]
            struct Settings { active_profile_name: Option<String> }
            let root = roaming.join("ProxyBridge");
            let active = read_source(&root.join("settings.json")).ok()
                .and_then(|bytes| serde_json::from_slice::<Settings>(without_bom(&bytes)).ok())
                .and_then(|settings| settings.active_profile_name);
            (active, vec![root.join("profiles")])
        }
    };
    let mut files = Vec::new();
    for folder in folders {
        let Ok(entries) = fs::read_dir(folder) else { continue; };
        let mut paths: Vec<_> = entries.flatten().filter_map(|entry| {
            entry.file_type().ok().filter(|kind| kind.is_file()).map(|_| entry.path())
        }).collect();
        paths.sort();
        files.extend(paths);
    }
    if matches!(source, Source::Proxifier) {
        for variable in ["ProgramFiles(x86)", "ProgramFiles", "ProgramData"] {
            if let Some(directory) = env::var_os(variable) {
                let file = PathBuf::from(directory).join("Proxifier/Default.ppx");
                if file.is_file() && !files.contains(&file) { files.push(file); }
            }
        }
    }
    let mut entries: Vec<_> = files.into_iter().filter_map(|path| {
        if !path.extension()?.to_str()?.eq_ignore_ascii_case(source.extension()) { return None; }
        let name = path.file_stem()?.to_str()?.to_owned();
        let id = path.to_str()?.to_owned();
        Some(SavedProfile { id, name, selected: false })
    }).collect();
    let selected = active.as_deref().and_then(|active| {
        entries.iter().position(|file| file.id.eq_ignore_ascii_case(active)).or_else(|| {
            entries.iter().position(|file| file.name.eq_ignore_ascii_case(active) ||
                Path::new(&file.id).file_name().is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case(active)))
        })
    }).or_else(|| entries.iter().position(|file| file.name.eq_ignore_ascii_case("Default"))).unwrap_or(0);
    if let Some(entry) = entries.get_mut(selected) { entry.selected = true; }
    let duplicate_names: Vec<_> = entries.iter().map(|entry| entry.name.clone()).collect();
    for entry in &mut entries {
        if duplicate_names.iter().filter(|name| name.eq_ignore_ascii_case(&entry.name)).count() > 1 {
            entry.name = format!("{} · {}", entry.name, entry.id);
        }
    }
    entries
}

fn read_source(path: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    File::open(path).and_then(|file| file.take((MAX_IMPORT_BYTES + 1) as u64).read_to_end(&mut bytes))
        .map_err(|error| format!("Could not read the source profile: {error}"))?;
    if bytes.len() > MAX_IMPORT_BYTES { return Err("The source profile is larger than 2 MB.".into()); }
    Ok(bytes)
}

fn without_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes)
}

fn xml_text(bytes: &[u8]) -> Result<String, String> {
    let utf16 = if let Some(data) = bytes.strip_prefix(&[0xff, 0xfe]) { Some((data, true)) }
        else { bytes.strip_prefix(&[0xfe, 0xff]).map(|data| (data, false)) };
    if let Some((data, little_endian)) = utf16 {
        if data.len() % 2 != 0 { return Err("Invalid UTF-16 Proxifier profile.".into()); }
        let words: Vec<_> = data.chunks_exact(2).map(|pair| {
            let pair = [pair[0], pair[1]];
            if little_endian { u16::from_le_bytes(pair) } else { u16::from_be_bytes(pair) }
        }).collect();
        return String::from_utf16(&words).map_err(|_| "Invalid UTF-16 Proxifier profile.".into());
    }
    String::from_utf8(without_bom(bytes).to_vec()).map_err(|_| "The Proxifier profile must use UTF-8 or UTF-16.".into())
}

fn proxifier_active() -> Option<String> {
    let key: Vec<u16> = r"Software\Initex\Proxifier\Settings".encode_utf16().chain([0]).collect();
    for value in ["ActiveProfile4", "ActiveProfile"] {
        let value: Vec<u16> = value.encode_utf16().chain([0]).collect();
        let mut buffer = vec![0u16; 32768];
        let mut size = (buffer.len() * 2) as u32;
        let result = unsafe {
            RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), value.as_ptr(), RRF_RT_REG_SZ,
                null_mut(), buffer.as_mut_ptr().cast(), &mut size)
        };
        if result == 0 {
            let text = String::from_utf16_lossy(&buffer[..size as usize / 2]);
            let text = text.trim_matches('\0');
            if !text.is_empty() { return Some(text.into()); }
        }
    }
    None
}

fn interface_alias(id: &str) -> Option<String> {
    let hex = id.trim().trim_start_matches('{').trim_end_matches('}').replace('-', "");
    if hex == "00000000000000000000000000000000" || hex.len() != 32 { return None; }
    let guid = GUID::from_u128(u128::from_str_radix(&hex, 16).ok()?);
    let mut luid = NET_LUID_LH::default();
    let mut buffer = [0u16; 257];
    if unsafe { ConvertInterfaceGuidToLuid(&guid, &mut luid) } != 0 ||
        unsafe { ConvertInterfaceLuidToAlias(&luid, buffer.as_mut_ptr(), buffer.len()) } != 0 {
        return None;
    }
    let length = buffer.iter().position(|&word| word == 0)?;
    Some(String::from_utf16_lossy(&buffer[..length]))
}

#[derive(Default, Serialize)]
pub(crate) struct ImportReport {
    pub added: usize,
    duplicates: usize,
    skipped: Vec<String>,
}

pub(crate) fn merge(roaming: &Path, source: Source, selected: &str, profile: &mut Profile) -> Result<ImportReport, String> {
    let file = saved_profiles(roaming, source).into_iter().find(|file| file.id == selected)
        .ok_or("The source profile is no longer available. Open Import rules again.")?;
    merge_contents(source, &read_source(Path::new(&file.id))?, profile, interface_alias)
}

fn merge_contents(
    source: Source, bytes: &[u8], profile: &mut Profile, resolve_adapter: impl Fn(&str) -> Option<String>,
) -> Result<ImportReport, String> {
    let mut report = ImportReport::default();
    match source {
        Source::ProxyBridge => {
            let imported: BridgeProfile = serde_json::from_slice(without_bom(bytes))
                .map_err(|_| "Could not read the ProxyBridge profile format.")?;
            for rule in &imported.proxy_rules {
                accept(profile, &mut report, &rule.name, rule.translate(&imported))?;
            }
        }
        Source::Proxifier => {
            let imported: Ppx = quick_xml::de::from_str(&xml_text(bytes)?)
                .map_err(|_| "Could not read the Proxifier XML profile.")?;
            for rule in &imported.rule_list.rules {
                accept(profile, &mut report, &rule.name, rule.translate(&imported, &resolve_adapter))?;
            }
        }
    }
    Ok(report)
}

fn accept(profile: &mut Profile, report: &mut ImportReport, name: &str, candidate: Result<Rule, String>) -> Result<(), String> {
    let mut rule = match candidate {
        Ok(rule) => rule,
        Err(error) => {
            report.skipped.push(format!("{}: {error}", short_name(name)));
            return Ok(());
        }
    };
    rule.id = "import".into();
    let candidate = Profile { rules: vec![rule.clone()], ..Profile::default() };
    if let Err(error) = candidate.validate() {
        report.skipped.push(error);
        return Ok(());
    }
    if profile.rules.iter().any(|existing| {
        rule.id.clone_from(&existing.id);
        rule.proxy_id.clone_from(&existing.proxy_id);
        existing == &rule
    }) {
        report.duplicates += 1;
    } else if profile.rules.len() == 200 {
        report.skipped.push(format!("{}: The LanePivot profile has reached 200 rules.", short_name(name)));
    } else {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| "Could not generate an imported rule ID.")?;
        rule.id = random.iter().map(|byte| format!("{byte:02x}")).collect();
        rule.proxy_id = None;
        profile.rules.push(rule);
        report.added += 1;
    }
    Ok(())
}

fn short_name(name: &str) -> String {
    let mut result = String::new();
    for character in name.trim().chars().filter(|character| !character.is_control()) {
        if result.len() + character.len_utf8() > 100 { break; }
        result.push(character);
    }
    if result.is_empty() { "Imported rule".into() } else { result }
}

fn action(value: &str) -> Result<Action, String> {
    match value.to_ascii_lowercase().as_str() {
        "proxy" => Ok(Action::Proxy),
        "direct" => Ok(Action::Direct),
        "block" => Ok(Action::Block),
        "chain" => Err("Proxy chains are unsupported.".into()),
        _ => Err("Unknown rule action.".into()),
    }
}

fn endpoint(scheme: &str, host: &str, port: &str) -> Result<String, String> {
    let address = host.trim().trim_start_matches('[').trim_end_matches(']');
    let host = if address.parse::<Ipv6Addr>().is_ok() { format!("[{address}]") } else { address.into() };
    let endpoint = format!("{scheme}://{host}:{}", port.trim());
    profile::proxy_parts(&endpoint).map_err(|_| "Invalid proxy endpoint.")?;
    Ok(endpoint)
}

fn bridge_hosts(ips: &str, domains: &str) -> String {
    [ips, domains].into_iter().map(str::trim).filter(|input| !input.is_empty() && *input != "*")
        .collect::<Vec<_>>().join("; ")
}

fn applications(field: &str) -> Result<String, String> {
    profile::application_items(field)?.into_iter().map(|item| {
        if item.to_ascii_lowercase().starts_with("pid=") {
            return Err("Process ID conditions cannot be imported.".to_owned());
        }
        let mut name = item.to_owned();
        if !item.contains(['\\', '/', '.', '*', '?', '=']) {
            name.push_str(".exe");
        }
        if name.contains([';', ',']) { name = format!("\"{name}\""); }
        Ok(name)
    }).collect::<Result<Vec<_>, _>>().map(|items| items.join("; "))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct BridgeProfile {
    #[serde(default)]
    proxy_configs: Vec<BridgeProxy>,
    #[serde(default, alias = "DefaultProxyId")]
    default_proxy_config_id: Option<u64>,
    proxy_rules: Vec<BridgeRule>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct BridgeProxy {
    id: u64,
    #[serde(rename = "Type")]
    kind: String,
    host: String,
    port: Port,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Port { Text(String), Number(u16) }

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct BridgeRule {
    name: String,
    #[serde(default)]
    process_name: String,
    #[serde(default)]
    target_hosts: Option<String>,
    #[serde(default)]
    target_domains: Option<String>,
    #[serde(default)]
    target_ports: Option<String>,
    #[serde(default)]
    protocol: String,
    action: String,
    #[serde(default = "yes")]
    is_enabled: bool,
    #[serde(default)]
    localhost_via_proxy: bool,
    #[serde(default)]
    proxy_config_id: u64,
}

fn yes() -> bool { true }

impl BridgeRule {
    fn translate(&self, source: &BridgeProfile) -> Result<Rule, String> {
        let action = action(&self.action)?;
        let protocol = match self.protocol.to_ascii_lowercase().as_str() {
            "tcp" => RuleProtocol::Tcp,
            "udp" => RuleProtocol::Udp,
            "" | "both" => RuleProtocol::Both,
            _ => return Err("Unknown transport protocol.".into()),
        };
        let proxy = if action == Action::Proxy {
            if self.localhost_via_proxy { return Err("Proxying loopback destinations is unsupported.".into()); }
            let id = if self.proxy_config_id == 0 { source.default_proxy_config_id } else { Some(self.proxy_config_id) };
            let proxy = match id.filter(|id| *id != 0) {
                Some(id) => source.proxy_configs.iter().find(|proxy| proxy.id == id),
                None => source.proxy_configs.first(),
            }.ok_or("The rule references an unavailable proxy or chain.")?;
            if proxy.username.as_deref().is_some_and(|value| !value.is_empty()) ||
                proxy.password.as_deref().is_some_and(|value| !value.is_empty()) {
                return Err("Proxy credentials are unsupported.".into());
            }
            let scheme = match proxy.kind.to_ascii_lowercase().as_str() {
                "socks5" => "socks5", "http" => "http", "https" => "https",
                _ => return Err("Unsupported proxy type.".into()),
            };
            let port = match &proxy.port { Port::Text(text) => text.clone(), Port::Number(number) => number.to_string() };
            endpoint(scheme, &proxy.host, &port)?
        } else { String::new() };
        Ok(Rule {
            id: String::new(), name: short_name(&self.name), enabled: self.is_enabled,
            applications: applications(&self.process_name)?,
            hosts: bridge_hosts(self.target_hosts.as_deref().unwrap_or_default(), self.target_domains.as_deref().unwrap_or_default()),
            ports: self.target_ports.as_deref().unwrap_or_default().trim().into(),
            protocol, action, proxy, proxy_id: None, adapter: AdapterSelection::Default,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Ppx {
    #[serde(default)]
    proxy_list: PpxProxyList,
    rule_list: PpxRuleList,
}

#[derive(Default, Deserialize)]
struct PpxProxyList {
    #[serde(rename = "Proxy", default)]
    proxies: Vec<PpxProxy>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct PpxProxy {
    #[serde(rename = "@id")]
    id: String,
    #[serde(rename = "@type")]
    kind: String,
    address: String,
    port: String,
    authentication: Option<PpxAuthentication>,
}

#[derive(Deserialize)]
struct PpxAuthentication {
    #[serde(rename = "@enabled", default = "yes")]
    enabled: bool,
}

#[derive(Deserialize)]
struct PpxRuleList {
    #[serde(rename = "Rule", default)]
    rules: Vec<PpxRule>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct PpxRule {
    #[serde(rename = "@enabled", default = "yes")]
    enabled: bool,
    #[serde(rename = "@interfaceId", default)]
    interface_id: String,
    name: String,
    #[serde(default)]
    applications: String,
    #[serde(default)]
    targets: String,
    #[serde(default)]
    ports: String,
    action: PpxAction,
}

#[derive(Deserialize)]
struct PpxAction {
    #[serde(rename = "@type")]
    kind: String,
    #[serde(rename = "$text", default)]
    value: String,
}

impl PpxRule {
    fn translate(&self, source: &Ppx, resolve: &impl Fn(&str) -> Option<String>) -> Result<Rule, String> {
        let action = action(&self.action.kind)?;
        let proxy = if action == Action::Proxy {
            let proxy = source.proxy_list.proxies.iter().find(|proxy| proxy.id == self.action.value.trim())
                .ok_or("The rule references an unavailable proxy or chain.")?;
            if proxy.authentication.as_ref().is_some_and(|auth| auth.enabled) {
                return Err("Proxy credentials are unsupported.".into());
            }
            let scheme = match proxy.kind.to_ascii_lowercase().as_str() {
                "socks5" => "socks5",
                // Proxifier labels plain HTTP CONNECT as HTTPS.
                "https" => "http",
                "http" => return Err("Proxifier's HTTP-only forward proxy is unsupported.".into()),
                _ => return Err("Unsupported proxy type.".into()),
            };
            endpoint(scheme, &proxy.address, &proxy.port)?
        } else { String::new() };
        let adapter = if action == Action::Block || self.interface_id.trim().is_empty() ||
            self.interface_id.trim().trim_matches(['{', '}']) == "00000000-0000-0000-0000-000000000000" {
            AdapterSelection::Default
        } else {
            let adapter = resolve(&self.interface_id).ok_or("The rule's assigned Windows adapter could not be found.")?;
            AdapterSelection::Named(adapter)
        };
        let mut hosts = self.targets.trim().to_owned();
        if hosts.contains("%ComputerName%") {
            if let Ok(name) = env::var("COMPUTERNAME") { hosts = hosts.replace("%ComputerName%", &name); }
        }
        if hosts == "*.*" { hosts = "*".into(); }
        if action == Action::Proxy && adapter != AdapterSelection::Default &&
            profile::proxy_parts(&proxy).is_ok_and(|(_, host, _)| host.eq_ignore_ascii_case("localhost") ||
                host.parse::<IpAddr>().is_ok_and(|ip| profile::normalize_ip(ip).is_loopback())) {
            return Err("A local proxy uses the proxy client's adapter. Add this rule with Windows default.".into());
        }
        Ok(Rule {
            id: String::new(), name: short_name(&self.name), enabled: self.enabled,
            applications: applications(&self.applications)?, hosts, ports: self.ports.trim().into(),
            protocol: RuleProtocol::Tcp, action, proxy, proxy_id: None, adapter,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_bridge_protocol_proxy_selection_and_domain_lists_in_order() {
        let input = br#"{"DefaultProxyConfigId":3,"ProxyConfigs":[
            {"Id":1,"Type":"SOCKS5","Host":"127.0.0.1","Port":"10808"},
            {"Id":3,"Type":"SOCKS5","Host":"127.0.0.1","Port":10809}],
            "ProxyRules":[
            {"Name":"Discord","ProcessName":"Discord.exe","Action":"PROXY","ProxyConfigId":0,"Protocol":"UDP","TargetHosts":"*","TargetDomains":"example.com","TargetPorts":"443","IsEnabled":false},
            {"Name":"Edge","Action":"DIRECT","ProcessName":"msedge.exe","TargetHosts":null,"TargetPorts":null,"Protocol":"TCP"},
            {"Name":"Chain","Action":"PROXY","ProxyConfigId":5}
            ]}"#;
        let mut profile = Profile::default();
        let report = merge_contents(Source::ProxyBridge, input, &mut profile, |_| None).unwrap();
        assert_eq!((report.added, report.skipped.len()), (2, 1));
        assert_eq!(profile.rules[0].proxy, "socks5://127.0.0.1:10809");
        assert_eq!(profile.rules[0].hosts, "example.com");
        assert_eq!(profile.rules[0].protocol, RuleProtocol::Udp);
        assert!(!profile.rules[0].enabled);
        let edge = profile.rules[1].criteria().unwrap();
        assert!(edge.hosts.is_empty());
        assert!(edge.matches_port(65535));
        let repeat = merge_contents(Source::ProxyBridge, input, &mut profile, |_| None).unwrap();
        assert_eq!((repeat.added, repeat.duplicates), (0, 2));
    }

    #[test]
    fn imports_ppx_proxy_ids_and_interface_and_skips_auth_without_copying_it() {
        let input = br#"<ProxifierProfile><ProxyList>
           <Proxy id="100" type="HTTPS"><Address>proxy.example.net</Address><Port>8080</Port></Proxy>
           <Proxy id="101" type="SOCKS5"><Address>127.0.0.1</Address><Port>10808</Port>
               <Authentication enabled="true"><Username>secret-user</Username><Password>secret-password</Password></Authentication></Proxy>
           </ProxyList><RuleList>
           <Rule enabled="true" interfaceId="{abcd}"><Name>Game</Name><Applications>game*.exe; launcher</Applications>
             <Targets>192.0.2.1-192.0.2.9</Targets><Ports>100-200</Ports><Action type="Direct"/></Rule>
           <Rule enabled="false"><Name>Proxy</Name><Action type="Proxy">100</Action></Rule>
           <Rule><Name>Private</Name><Action type="Proxy">101</Action></Rule>
           </RuleList></ProxifierProfile>"#;
        let mut profile = Profile::default();
        let report = merge_contents(Source::Proxifier, input, &mut profile, |id| {
            (id == "{abcd}").then(|| "Lab Ethernet".into())
        }).unwrap();
        assert_eq!((report.added, report.skipped.len()), (2, 1));
        assert_eq!(profile.rules[0].adapter, AdapterSelection::Named("Lab Ethernet".into()));
        assert_eq!(profile.rules[0].applications, "game*.exe; launcher.exe");
        assert_eq!(profile.rules[1].proxy, "http://proxy.example.net:8080");
        assert_eq!(profile.rules[1].protocol, RuleProtocol::Tcp);
        assert!(!profile.rules[1].enabled);
        let defaults = profile.rules[1].criteria().unwrap();
        assert!(defaults.hosts.is_empty());
        assert!(defaults.matches_port(1));
        assert!(defaults.matches_port(65535));
        assert!(!serde_json::to_string(&profile).unwrap().contains("secret-"));
    }
}
