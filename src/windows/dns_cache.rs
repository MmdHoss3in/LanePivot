use crate::profile::{normalize_ip, wildcard_match};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet}, ffi::OsString, io, net::IpAddr,
    os::windows::{ffi::OsStringExt, process::CommandExt}, path::PathBuf, process::Command,
    time::{Duration, Instant},
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

pub(super) type Addresses = HashMap<IpAddr, Instant>;
type Answers = HashMap<String, Vec<(Answer, Instant)>>;

#[derive(Clone)]
enum Answer { Address(IpAddr), Alias(String) }

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Record {
    entry: Option<String>,
    name: Option<String>,
    #[serde(rename = "Type")]
    kind: u16,
    time_to_live: u32,
    data: Option<String>,
}

pub(super) fn read(masks: &[String]) -> io::Result<HashMap<String, Addresses>> {
    let mut buffer = vec![0u16; 32768];
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if length == 0 || length >= buffer.len() { return Err(io::Error::other("Windows system directory is unavailable")); }
    let powershell = PathBuf::from(OsString::from_wide(&buffer[..length])).join(r"WindowsPowerShell\v1.0");
    // Load only system modules when this runs in the elevated worker.
    let output = Command::new(powershell.join("powershell.exe"))
        .env("PSModulePath", powershell.join("Modules"))
        .current_dir(&powershell)
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", r#"
            $ErrorActionPreference = 'Stop'
            $env:PSModulePath = "$PSHOME\Modules"
            [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
            $records = @(DnsClient\Get-DnsClientCache -Status Success -Section Answer -Type A,AAAA,CNAME |
                Microsoft.PowerShell.Utility\Select-Object Entry,Name,Type,TimeToLive,Data)
            Microsoft.PowerShell.Utility\ConvertTo-Json -InputObject $records -Compress
        "#])
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()?;
    if !output.status.success() { return Err(io::Error::other("Windows DNS cache query failed")); }
    let bytes = output.stdout.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&output.stdout);
    let records = serde_json::from_slice::<Vec<Record>>(bytes)
        .map_err(|_| io::Error::other("Windows DNS cache returned an unexpected format"))?;
    Ok(match_records(records, masks, Instant::now()))
}

fn name(value: &str) -> String { value.trim_end_matches('.').to_ascii_lowercase() }

fn match_records(records: Vec<Record>, masks: &[String], now: Instant) -> HashMap<String, Addresses> {
    let mut answers = Answers::new();
    for record in records {
        let Some(data) = record.data else { continue; };
        let Some(expiry) = now.checked_add(Duration::from_secs(record.time_to_live.into())) else { continue; };
        if expiry <= now { continue; }
        let answer = match record.kind {
            1 | 28 => match data.parse::<IpAddr>() {
                Ok(ip) => Answer::Address(normalize_ip(ip)),
                Err(_) => continue,
            },
            5 => Answer::Alias(name(&data)),
            _ => continue,
        };
        for owner in [record.name, record.entry].into_iter().flatten() {
            let owner = name(&owner);
            if !owner.is_empty() { answers.entry(owner).or_default().push((answer.clone(), expiry)); }
        }
    }

    let mut grouped: HashMap<_, _> = masks.iter().cloned().map(|mask| (mask, Addresses::new())).collect();
    for owner in answers.keys() {
        let matching: Vec<_> = masks.iter().filter(|mask| wildcard_match(mask, owner)).collect();
        if matching.is_empty() { continue; }
        let mut pending = vec![(owner.as_str(), None)];
        let mut visited = HashSet::new();
        let mut addresses = Addresses::new();
        while let Some((alias, chain_expiry)) = pending.pop() {
            if visited.len() == 32 { break; }
            if !visited.insert(alias) { continue; }
            if let Some(records) = answers.get(alias) {
                for (answer, expiry) in records {
                    let expiry = chain_expiry.map_or(*expiry, |previous: Instant| previous.min(*expiry));
                    match answer {
                        Answer::Address(ip) => insert_address(&mut addresses, *ip, expiry),
                        Answer::Alias(target) => pending.push((target.as_str(), Some(expiry))),
                    }
                }
            }
        }
        for mask in matching {
            if let Some(result) = grouped.get_mut(mask) {
                for (&ip, &expiry) in &addresses { insert_address(result, ip, expiry); }
            }
        }
    }
    grouped
}

fn insert_address(addresses: &mut Addresses, ip: IpAddr, expiry: Instant) {
    addresses.entry(ip).and_modify(|previous| *previous = (*previous).max(expiry)).or_insert(expiry);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_match_subdomains_through_cached_aliases_for_their_remaining_ttl() {
        let rows = serde_json::from_str(r#"[
            {"Entry":"VOICE.DISCORD.GG","Name":"voice.discord.gg.","Type":5,"TimeToLive":8,"Data":"example.net."},
            {"Entry":"example.net","Name":"example.net","Type":1,"TimeToLive":60,"Data":"192.0.2.1"},
            {"Entry":"discord.gg","Name":"discord.gg","Type":1,"TimeToLive":60,"Data":"192.0.2.2"},
            {"Entry":"notdiscord.gg","Name":"notdiscord.gg","Type":1,"TimeToLive":60,"Data":"192.0.2.3"},
            {"Entry":"old.discord.gg","Name":"old.discord.gg","Type":1,"TimeToLive":0,"Data":"192.0.2.4"},
            {"Entry":"region.voice.discord.gg","Name":"region.voice.discord.gg","Type":28,"TimeToLive":60,"Data":"2001:db8::1"}
        ]"#).unwrap();
        let now = Instant::now();
        let result = match_records(rows, &["*.discord.gg".into()], now);
        assert_eq!(result["*.discord.gg"].len(), 2);
        assert_eq!(result["*.discord.gg"][&"192.0.2.1".parse().unwrap()], now + Duration::from_secs(8));
        assert!(result["*.discord.gg"].contains_key(&"2001:db8::1".parse().unwrap()));
    }
}
