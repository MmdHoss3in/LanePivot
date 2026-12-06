use std::{fmt::Write as _, mem::{size_of, size_of_val}, path::Path, ptr::null};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatus,
    QUERY_SERVICE_CONFIGW, SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_DISABLED, SERVICE_QUERY_CONFIG,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOPPED,
    SERVICE_STOP_PENDING,
};

struct ServiceHandle(SC_HANDLE);

impl ServiceHandle {
    fn new(handle: SC_HANDLE) -> Option<Self> {
        (!handle.is_null()).then(|| Self(handle))
    }

    fn open(&self, name: &str, access: u32) -> Option<Self> {
        let name: Vec<_> = name.encode_utf16().chain([0]).collect();
        Self::new(unsafe { OpenServiceW(self.0, name.as_ptr(), access) })
    }

    fn status(&self) -> Option<u32> {
        let mut status = SERVICE_STATUS::default();
        let ok = unsafe { QueryServiceStatus(self.0, &mut status) };
        (ok != 0).then_some(status.dwCurrentState)
    }

    fn driver_configuration(&self) -> Option<(String, bool)> {
        // QueryServiceConfigW allows at most 8 KiB. Use aligned, initialized memory
        // because the returned structure contains pointers into the same buffer.
        const MAX_CONFIG_BYTES: usize = 8192;
        let mut buffer = [0usize; MAX_CONFIG_BYTES / size_of::<usize>()];
        let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        let mut needed = 0;
        if unsafe { QueryServiceConfigW(self.0, config, size_of_val(&buffer) as u32, &mut needed) } == 0 {
            return None;
        }
        let config = unsafe { &*config };
        let offset = (config.lpBinaryPathName as usize).checked_sub(buffer.as_ptr() as usize)?;
        let words = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u16>(), MAX_CONFIG_BYTES / size_of::<u16>()) };
        let path = words.get(offset / size_of::<u16>()..)?;
        let end = path.iter().position(|&word| word == 0)?;
        Some((String::from_utf16_lossy(&path[..end]), config.dwStartType == SERVICE_DISABLED))
    }
}

impl Drop for ServiceHandle {
    fn drop(&mut self) { unsafe { CloseServiceHandle(self.0); } }
}

pub(super) fn conflict_message() -> String {
    let Some(manager) = ServiceHandle::new(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) }) else {
        return describe_conflict(None, None, None);
    };
    let proxybridge = manager.open("ProxyBridgeSvc", SERVICE_QUERY_STATUS).and_then(|service| service.status());
    let driver_status = manager.open("WinDivert", SERVICE_QUERY_STATUS).and_then(|service| service.status());
    let driver_config = manager.open("WinDivert", SERVICE_QUERY_CONFIG).and_then(|service| service.driver_configuration());
    let mut message = describe_conflict(proxybridge, driver_status, driver_config.as_ref().map(|(path, disabled)| (path.as_str(), *disabled)));
    let netlimiter = ["nlsvc", "nldrv"].map(|name| manager.open(name, SERVICE_QUERY_STATUS).and_then(|service| service.status()));
    if netlimiter.contains(&Some(SERVICE_RUNNING)) {
        let _ = write!(message, " NetLimiter status: nlsvc {}, nldrv {}.", state_label(netlimiter[0]), state_label(netlimiter[1]));
    }
    message
}

pub(super) fn driver_status() -> &'static str {
    let manager = ServiceHandle::new(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) });
    let driver = manager.and_then(|manager| manager.open("WinDivert", SERVICE_QUERY_STATUS));
    state_label(driver.and_then(|driver| driver.status()))
}

fn state_label(state: Option<u32>) -> &'static str {
    match state {
        Some(SERVICE_RUNNING) => "running",
        Some(SERVICE_STOPPED) => "stopped",
        Some(SERVICE_START_PENDING) => "starting",
        Some(SERVICE_STOP_PENDING) => "stopping",
        _ => "state unavailable",
    }
}

fn describe_conflict(proxybridge: Option<u32>, driver_status: Option<u32>, driver: Option<(&str, bool)>) -> String {
    let mut message = "A Windows packet-filtering object is still in use (FWP_E_IN_USE, 0x8032000A).".to_owned();
    let proxybridge_driver = driver.is_some_and(|(path, _)| {
        Path::new(path.trim_matches('"')).parent().and_then(Path::file_name)
            .is_some_and(|name| name.eq_ignore_ascii_case("ProxyBridge"))
    });
    if matches!(proxybridge, Some(SERVICE_RUNNING | SERVICE_START_PENDING)) {
        let state = if proxybridge == Some(SERVICE_RUNNING) { "running" } else { "starting" };
        let _ = write!(message, " ProxyBridge Service (ProxyBridgeSvc) is {state}.");
        message.push_str(" Stop ProxyBridge Service in Windows Services, then try Start again. If the error remains, restart Windows and try LanePivot before starting ProxyBridge.");
    } else if proxybridge_driver {
        message.push_str(" Windows has WinDivert registered from ProxyBridge. Restart Windows and try LanePivot before starting ProxyBridge.");
    } else {
        message.push_str(" Quit other apps using WinDivert, then try Start again. Restart Windows if the error remains.");
    }
    if let Some((path, disabled)) = driver.filter(|(path, _)| !path.is_empty()) {
        let state = state_label(driver_status);
        let start = if disabled { ", startup type disabled" } else { "" };
        let path = path.replace(['\r', '\n'], " ");
        let _ = write!(message, " Registered WinDivert driver ({state}{start}): {path}.");
    }
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROXYBRIDGE_DRIVER: &str = r"\??\C:\Program Files\ProxyBridge\WinDivert64.sys";

    #[test]
    fn reports_running_proxybridge_and_disabled_driver_start_separately() {
        let message = describe_conflict(Some(SERVICE_RUNNING), Some(SERVICE_RUNNING), Some((PROXYBRIDGE_DRIVER, true)));
        assert!(message.contains("ProxyBridge Service (ProxyBridgeSvc) is running"));
        assert!(message.contains("Stop ProxyBridge Service in Windows Services"));
        assert!(message.contains("running, startup type disabled"));
        assert!(message.contains(PROXYBRIDGE_DRIVER));
    }

    #[test]
    fn distinguishes_a_registered_proxybridge_driver_from_a_running_proxybridge_service() {
        let message = describe_conflict(Some(SERVICE_STOPPED), Some(SERVICE_RUNNING), Some((PROXYBRIDGE_DRIVER, true)));
        assert!(message.contains("Windows has WinDivert registered from ProxyBridge"));
        assert!(!message.contains("Stop ProxyBridge Service"));
    }

    #[test]
    fn leaves_the_owner_unspecified_when_service_information_is_unavailable() {
        let message = describe_conflict(None, None, None);
        assert!(message.contains("Quit other apps using WinDivert"));
        assert!(!message.contains("ProxyBridge"));
    }
}
