use crate::profile::{self, Action, Profile, Rule};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub(crate) const MAX_WORKSPACE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Workspace {
    pub revision: u32,
    pub active_profile: String,
    pub profiles: Vec<NamedProfile>,
    pub proxies: Vec<SavedProxy>,
    pub adapter_order: Vec<String>,
    pub default_to_primary: bool,
    pub minimize_to_tray: bool,
    #[serde(default = "default_update_checks")]
    pub check_updates_on_startup: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dismissed_update: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NamedProfile {
    pub id: String,
    pub name: String,
    pub rules: Vec<Rule>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SavedProxy {
    pub id: String,
    pub name: String,
    pub url: String,
}

impl From<Profile> for Workspace {
    fn from(profile: Profile) -> Self {
        Self {
            revision: 0,
            active_profile: "default".into(),
            profiles: vec![NamedProfile { id: "default".into(), name: "Default".into(), rules: profile.rules }],
            proxies: Vec::new(),
            adapter_order: profile.adapter_order,
            default_to_primary: profile.default_to_primary,
            minimize_to_tray: profile.minimize_to_tray,
            check_updates_on_startup: default_update_checks(),
            dismissed_update: None,
        }
    }
}

impl Default for Workspace {
    fn default() -> Self { Profile::default().into() }
}

fn default_update_checks() -> bool { true }

impl Workspace {
    pub fn from_settings(bytes: &[u8]) -> Result<Self, String> {
        let mut settings = match serde_json::from_slice(bytes) {
            Ok(settings) => settings,
            Err(error) => Self::from(Profile::from_settings(bytes)
                .map_err(|_| format!("Could not read the LanePivot profiles: {error}"))?),
        };
        settings.normalize()?;
        Ok(settings)
    }

    pub fn routing_profile(&self) -> Result<Profile, String> {
        let active = self.profiles.iter().find(|profile| profile.id == self.active_profile)
            .ok_or("Select an active routing profile.")?;
        Ok(self.with_rules(active.rules.clone()))
    }

    pub fn replace_active_rules(&mut self, rules: Vec<Rule>) -> Result<(), String> {
        let active = self.profiles.iter_mut().find(|profile| profile.id == self.active_profile)
            .ok_or("Select an active routing profile.")?;
        active.rules = rules;
        Ok(())
    }

    fn with_rules(&self, rules: Vec<Rule>) -> Profile {
        Profile {
            rules,
            adapter_order: self.adapter_order.clone(),
            default_to_primary: self.default_to_primary,
            minimize_to_tray: self.minimize_to_tray,
        }
    }

    pub fn normalize(&mut self) -> Result<(), String> {
        if self.profiles.len() > 32 { return Err("LanePivot supports up to 32 named profiles.".into()); }
        if self.proxies.len() > 256 { return Err("LanePivot supports up to 256 saved proxies.".into()); }
        validate_names(self.profiles.iter_mut().map(|record| (&record.id, &mut record.name)), "Profile")?;
        validate_names(self.proxies.iter_mut().map(|record| (&record.id, &mut record.name)), "Proxy")?;
        if !self.profiles.iter().any(|profile| profile.id == self.active_profile) {
            return Err("Select an active routing profile.".into());
        }
        for proxy in &mut self.proxies {
            proxy.url = proxy.url.trim().to_owned();
            profile::proxy_parts(&proxy.url).map_err(|error| format!("{}: {error}", proxy.name))?;
        }
        for named in &mut self.profiles {
            for rule in &mut named.rules {
                if rule.action != Action::Proxy {
                    rule.proxy_id = None;
                    rule.proxy.clear();
                    continue;
                }
                let index = if let Some(id) = &rule.proxy_id {
                    self.proxies.iter().position(|proxy| &proxy.id == id)
                        .ok_or_else(|| format!("{}: '{}' refers to a removed proxy.", named.name, rule.name))?
                } else {
                    find_or_add_proxy(&mut self.proxies, rule.proxy.trim())
                        .map_err(|error| format!("{}: {}: {error}", named.name, rule.name))?
                };
                rule.proxy.clone_from(&self.proxies[index].url);
                rule.proxy_id = Some(self.proxies[index].id.clone());
            }
        }
        for named in &self.profiles {
            self.with_rules(named.rules.clone()).validate().map_err(|error| format!("{}: {error}", named.name))?;
        }
        Ok(())
    }
}

fn validate_names<'a>(records: impl Iterator<Item = (&'a String, &'a mut String)>, kind: &str) -> Result<(), String> {
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    for (id, name) in records {
        *name = name.trim().to_owned();
        if id.is_empty() || id.len() > 64 || id.chars().any(char::is_control) ||
            name.is_empty() || name.len() > 100 || name.chars().any(char::is_control) {
            return Err(format!("{kind} names are required and must be at most 100 bytes."));
        }
        if !ids.insert(id) || !names.insert(name.to_lowercase()) {
            return Err(format!("{kind} names must be unique."));
        }
    }
    Ok(())
}

fn find_or_add_proxy(proxies: &mut Vec<SavedProxy>, url: &str) -> Result<usize, String> {
    if let Some(index) = proxies.iter().position(|proxy| proxy.url == url) { return Ok(index); }
    if proxies.len() >= 256 { return Err("LanePivot supports up to 256 saved proxies.".into()); }
    let (_, host, port) = profile::proxy_parts(url)?;
    let mut number = proxies.len() + 1;
    let id = loop {
        let id = format!("imported-proxy-{number}");
        if !proxies.iter().any(|proxy| proxy.id == id) { break id; }
        number += 1;
    };
    let endpoint = format!("{host}:{port}");
    let base = if endpoint.len() <= 80 { endpoint } else { format!("Imported proxy {number}") };
    let mut candidate = base.clone();
    let mut suffix = 2;
    while proxies.iter().any(|proxy| proxy.name.eq_ignore_ascii_case(&candidate)) {
        candidate = format!("{base} ({suffix})");
        suffix += 1;
    }
    proxies.push(SavedProxy { id, name: candidate, url: url.into() });
    Ok(proxies.len() - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrates_inline_proxies_and_keeps_profiles_isolated() {
        let legacy = br#"{"discord":true,"proxy":"socks5://127.0.0.1:10808","edge":false,"adapter":"Lab Ethernet"}"#;
        let mut result = Workspace::from_settings(legacy).unwrap();
        assert_eq!(result.profiles[0].name, "Default");
        assert_eq!(result.proxies.len(), 1);
        assert_eq!(result.profiles[0].rules[0].proxy_id.as_deref(), Some(result.proxies[0].id.as_str()));
        result.profiles.push(NamedProfile { id: "games".into(), name: "Games".into(), rules: Vec::new() });
        result.active_profile = "games".into();
        result.normalize().unwrap();
        assert!(result.routing_profile().unwrap().rules.is_empty());
        result.active_profile = "default".into();
        result.proxies[0].url = "socks5://127.0.0.1:10809".into();
        result.normalize().unwrap();
        assert_eq!(result.routing_profile().unwrap().rules[0].proxy, "socks5://127.0.0.1:10809");
        let stored = serde_json::to_vec(&result).unwrap();
        let reread = Workspace::from_settings(&stored).unwrap();
        assert_eq!(reread.profiles.len(), 2);
        assert_eq!(reread.proxies.len(), 1);
        result.proxies.clear();
        assert!(result.normalize().is_err());
    }
}
