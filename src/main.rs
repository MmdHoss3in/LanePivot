use serde::{Deserialize, Serialize};
use std::{env, fs, path::PathBuf, process};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
mod desktop_ipc;
#[cfg(windows)]
mod profile;

#[derive(Debug, Deserialize)]
struct ProxyBridgeProfile {
    #[serde(rename = "ProxyRules", default)]
    rules: Vec<ProxyBridgeRule>,
}

#[derive(Debug, Deserialize)]
struct ProxyBridgeRule {
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "ProcessName", default)]
    processes: String,
    #[serde(rename = "TargetHosts", default)]
    hosts: String,
    #[serde(rename = "TargetDomains", default)]
    domains: String,
    #[serde(rename = "TargetPorts", default)]
    ports: String,
    #[serde(rename = "Protocol", default)]
    protocol: String,
    #[serde(rename = "Action", default)]
    action: String,
    #[serde(rename = "IsEnabled", default)]
    enabled: bool,
    #[serde(rename = "ProxyConfigId", default)]
    proxy_id: u32,
    #[serde(rename = "LocalhostViaProxy", default)]
    localhost_via_proxy: bool,
}

#[derive(Debug, Serialize)]
struct RuleSummary<'a> {
    name: &'a str,
    processes: &'a str,
    hosts: &'a str,
    domains: &'a str,
    ports: &'a str,
    protocol: &'a str,
    action: &'a str,
    enabled: bool,
    proxy_id: u32,
    localhost_via_proxy: bool,
}

impl<'a> From<&'a ProxyBridgeRule> for RuleSummary<'a> {
    fn from(rule: &'a ProxyBridgeRule) -> Self {
        Self { name: &rule.name, processes: &rule.processes, hosts: &rule.hosts,
            domains: &rule.domains, ports: &rule.ports, protocol: &rule.protocol,
            action: &rule.action, enabled: rule.enabled, proxy_id: rule.proxy_id,
            localhost_via_proxy: rule.localhost_via_proxy }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("inspect-profile") => {
            let path = PathBuf::from(args.next().ok_or("Missing profile path")?);
            if args.next().is_some() {
                return Err("Usage: lanepivot inspect-profile <profile>".into());
            }
            let contents = fs::read(path)?;
            let profile: ProxyBridgeProfile = serde_json::from_slice(&contents)?;
            let summaries: Vec<_> = profile.rules.iter().map(RuleSummary::from).collect();
            println!("{}", serde_json::to_string_pretty(&summaries)?);
            Ok(())
        }
        #[cfg(windows)]
        Some("run") => windows::run(args.collect()),
        #[cfg(windows)]
        Some("--desktop-worker") => desktop_ipc::worker(args),
        #[cfg(windows)]
        Some("--test-proxy") => windows::check_proxy(&args.next().ok_or("Missing proxy")?.to_string_lossy()),
        #[cfg(windows)]
        Some("--check-desktop-runtime") => {
            let dll = desktop_ipc::bundled_runtime()?;
            println!("Found LanePivot's installed WinDivert runtime at {}", dll.display());
            Ok(())
        }
        Some("--version" | "-V") => {
            println!("LanePivot {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        None | Some("--help" | "-h") => {
            println!("LanePivot — Windows TCP/UDP router");
            println!("  run --direct --interface <alias> [--test-edge] [--windivert-dll <path>]");
            println!("  run --proxy <socks5|http|https>://<host:port> [--interface <alias>]");
            println!("      [--windivert-dll <path>] (HTTP and HTTPS CONNECT carry TCP only)");
            println!("      [--edge-direct <alias>] adds an independent direct Edge rule");
            println!("  By default the target is Discord. --test-edge switches Direct mode to Microsoft Edge.");
            println!("  inspect-profile <ProxyBridge .pbprofile>");
            Ok(())
        }
        _ => Err("Unknown or unavailable command. Use --help.".into()),
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("Error: {error}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_rule_without_exposing_proxy_credentials() {
        let input = r#"{"ProxyConfigs":[{"Password":"secret"}],"ProxyRules":[{"Name":"Discord","ProcessName":"Discord.exe","Protocol":"BOTH","Action":"PROXY","IsEnabled":true,"ProxyConfigId":1}]}"#;
        let profile: ProxyBridgeProfile = serde_json::from_str(input).unwrap();
        let output = serde_json::to_string(&RuleSummary::from(&profile.rules[0])).unwrap();
        assert!(output.contains("Discord.exe"));
        assert!(!output.contains("secret"));
    }
}
