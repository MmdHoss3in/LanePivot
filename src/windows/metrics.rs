use super::owners::interface_luid;
use std::{collections::HashSet, fmt, fs::File, io, os::windows::io::FromRawHandle, ptr::null};
use windows_sys::Win32::{
    Foundation::{SetLastError, ERROR_ALREADY_EXISTS, ERROR_NOT_FOUND},
    NetworkManagement::IpHelper::{GetIpInterfaceEntry, SetIpInterfaceEntry, MIB_IPINTERFACE_ROW},
    Networking::WinSock::{AF_INET, AF_INET6},
    System::Threading::CreateMutexW,
};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Interface { luid: u64, family: u16 }

#[derive(Clone)]
struct Target { name: String, interface: Interface }

impl fmt::Display for Target {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let family = if self.interface.family == AF_INET { "IPv4" } else { "IPv6" };
        write!(out, "{} ({family})", self.name)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Metric { Automatic, Manual(u32) }

impl Metric {
    fn from_row(row: &MIB_IPINTERFACE_ROW) -> Self {
        if row.UseAutomaticMetric { Self::Automatic } else { Self::Manual(row.Metric) }
    }
}

struct Change { target: Target, before: Metric, after: Metric }

#[derive(Default)]
pub(crate) struct Metrics {
    managed: Vec<Target>,
    exclusive: Option<File>,
    closed: bool,
}

impl Metrics {
    pub fn apply(&mut self, order: &[String]) -> Result<(), String> {
        if self.closed { return Err("The Windows metric session has already stopped.".into()); }
        let order = if order.len() >= 2 { order } else { &[] };
        if order.is_empty() && self.managed.is_empty() { return Ok(()); }
        if self.exclusive.is_none() { self.exclusive = Some(exclusive_session()?); }

        let mut managed = Vec::new();
        let mut selected = HashSet::new();
        let mut changes = Vec::new();
        for (position, name) in order.iter().enumerate() {
            let luid = interface_luid(name).map_err(|error| format!("Cannot find adapter '{name}': {error}"))?;
            let next = Metric::Manual(priority_metric(position, order.len()));
            let mut found = false;
            for family in [AF_INET, AF_INET6] {
                let interface = Interface { luid, family };
                let target = Target { name: name.clone(), interface };
                let Some(row) = read_row(&target)? else { continue; };
                found = true;
                if !selected.insert(interface) {
                    return Err(format!("Adapter '{name}' appears more than once in priority."));
                }
                changes.push(Change { target: target.clone(), before: Metric::from_row(&row), after: next });
                managed.push(target);
            }
            if !found { return Err(format!("Adapter '{name}' has no Windows IP interface to configure.")); }
        }
        for target in self.managed.iter().filter(|target| !selected.contains(&target.interface)) {
            let Some(row) = read_row(target)? else {
                // Preserve ownership for restoration when a removed USB adapter returns.
                managed.push(target.clone());
                continue;
            };
            changes.push(Change { target: target.clone(), before: Metric::from_row(&row), after: Metric::Automatic });
        }

        if let Err((error, failed_rollbacks)) = apply_changes(&changes, set_metric) {
            let mut errors = vec![error];
            for (target, error) in failed_rollbacks {
                errors.push(format!("Could not roll back {target}: {error}"));
                if !self.managed.iter().any(|entry| entry.interface == target.interface) {
                    self.managed.push(target);
                }
            }
            return Err(errors.join(" | "));
        }

        self.managed = managed;
        Ok(())
    }

    pub fn finish(&mut self) -> Result<bool, String> {
        self.finish_with(set_metric)
    }

    fn finish_with(&mut self, mut write: impl FnMut(&Target, Metric) -> Result<(), String>) -> Result<bool, String> {
        self.closed = true;
        let had_metrics = !self.managed.is_empty();
        let mut errors = Vec::new();
        self.managed.retain(|target| match write(target, Metric::Automatic) {
            Ok(()) => false,
            Err(error) => {
                errors.push(error);
                true
            }
        });
        if errors.is_empty() { Ok(had_metrics) } else { Err(errors.join(" | ")) }
    }
}

fn priority_metric(position: usize, count: usize) -> u32 {
    if position == 0 { 1 } else { 9999 - (count - position - 1) as u32 }
}

fn exclusive_session() -> Result<File, String> {
    // Keep the lock shared with the last release under the previous product name.
    let name: Vec<_> = r"Global\RouteForge-MetricSession".encode_utf16().chain([0]).collect();
    unsafe { SetLastError(0); }
    let handle = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
    let last_error = io::Error::last_os_error();
    if handle.is_null() { return Err(format!("Could not claim the Windows metric session: {last_error}")); }
    let token = unsafe { File::from_raw_handle(handle) };
    if last_error.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) {
        return Err("Another LanePivot worker is managing Windows adapter metrics.".into());
    }
    Ok(token)
}

fn read_row(target: &Target) -> Result<Option<MIB_IPINTERFACE_ROW>, String> {
    let mut row = MIB_IPINTERFACE_ROW { Family: target.interface.family, ..Default::default() };
    row.InterfaceLuid.Value = target.interface.luid;
    match unsafe { GetIpInterfaceEntry(&mut row) } {
        0 => Ok(Some(row)),
        ERROR_NOT_FOUND => Ok(None),
        status => Err(format!("Could not read the metric for {target}: {}", io::Error::from_raw_os_error(status as i32))),
    }
}

fn set_metric(target: &Target, metric: Metric) -> Result<(), String> {
    let mut row = read_row(target)?.ok_or_else(|| format!("Cannot set the metric for {target}. The interface is unavailable."))?;
    if Metric::from_row(&row) == metric { return Ok(()); }
    row.UseAutomaticMetric = metric == Metric::Automatic;
    if let Metric::Manual(value) = metric { row.Metric = value; }
    if row.Family == AF_INET { row.SitePrefixLength = 0; }
    let status = unsafe { SetIpInterfaceEntry(&mut row) };
    if status != 0 {
        return Err(format!("Could not set the metric for {target}: {}", io::Error::from_raw_os_error(status as i32)));
    }
    Ok(())
}

type FailedRollbacks = Vec<(Target, String)>;

fn apply_changes(
    changes: &[Change],
    mut write: impl FnMut(&Target, Metric) -> Result<(), String>,
) -> Result<(), (String, FailedRollbacks)> {
    for (index, change) in changes.iter().enumerate() {
        if change.before == change.after { continue; }
        if let Err(error) = write(&change.target, change.after) {
            let failed = changes[..index].iter().rev().filter(|step| step.before != step.after)
                .filter_map(|step| write(&step.target, step.before).err().map(|error| (step.target.clone(), error)))
                .collect();
            return Err((error, failed));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orders_one_two_and_four_adapters() {
        let metrics = |count| (0..count).map(|pos| priority_metric(pos, count)).collect::<Vec<_>>();
        assert_eq!(metrics(1), [1]);
        assert_eq!(metrics(2), [1, 9999]);
        assert_eq!(metrics(4), [1, 9997, 9998, 9999]);
    }

    #[test]
    fn a_single_ranked_adapter_needs_no_windows_lookup() {
        let mut session = Metrics::default();
        assert_eq!(session.apply(&[]), Ok(()));
        assert_eq!(session.apply(&["No such interface".into()]), Ok(()));
        assert!(session.exclusive.is_none());
    }

    #[test]
    fn rejected_reorder_restores_both_automatic_and_manual_metrics() {
        let step = |luid: u64, before, after| Change {
            target: Target { name: luid.to_string(), interface: Interface { luid, family: AF_INET } },
            before, after,
        };
        let changes = [
            step(1u64, Metric::Automatic, Metric::Manual(1)),
            step(2, Metric::Manual(50), Metric::Manual(9998)),
            step(3, Metric::Automatic, Metric::Manual(9999)),
        ];
        let mut writes = Vec::new();
        let result = apply_changes(&changes, |target, metric| {
            writes.push((target.interface.luid, metric));
            if target.interface.luid == 3 { Err("Windows refused the metric".into()) } else { Ok(()) }
        });
        assert!(result.is_err_and(|(_, failed)| failed.is_empty()));
        assert_eq!(writes, [
            (1, Metric::Manual(1)), (2, Metric::Manual(9998)), (3, Metric::Manual(9999)),
            (2, Metric::Manual(50)), (1, Metric::Automatic),
        ]);
    }

    #[test]
    fn shutdown_restores_independently_and_retries_only_the_failed_interface() {
        let target = |family| Target { name: "Primary".into(), interface: Interface { luid: 1, family } };
        let mut session = Metrics { managed: vec![target(AF_INET), target(AF_INET6)], ..Default::default() };
        let mut restored = Vec::new();
        let result = session.finish_with(|target, metric| {
            assert_eq!(metric, Metric::Automatic);
            if target.interface.family == AF_INET { return Err("Adapter is temporarily unavailable".into()); }
            restored.push(target.interface.family);
            Ok(())
        });
        assert!(result.is_err());
        assert!(session.closed);
        assert_eq!(restored, [AF_INET6]);
        assert_eq!(session.finish_with(|target, metric| {
            assert_eq!(metric, Metric::Automatic);
            restored.push(target.interface.family);
            Ok(())
        }), Ok(true));
        assert_eq!(restored, [AF_INET6, AF_INET]);
        assert!(session.managed.is_empty());
    }
}
