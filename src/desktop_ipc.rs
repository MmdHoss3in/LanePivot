use sha2::{Digest, Sha256};
use std::{ffi::OsString, fs, io, os::windows::{ffi::OsStringExt, io::AsRawHandle}, path::PathBuf};
use windows_sys::Win32::{
    System::Com::CoTaskMemFree,
    UI::Shell::{SHGetKnownFolderPath, FOLDERID_ProgramFilesX64},
};
use crate::{
    profile::{Profile, APPLIED, MAX_PROFILE_BYTES, READY, REJECTED, START, STOP, UPDATE},
    windows::{metrics::Metrics, policy::Policy},
};
use std::sync::Mutex;

#[link(name = "kernel32")]
extern "system" {
    fn SetStdHandle(kind: u32, handle: isize) -> i32;
}

pub const PREFIX: &str = r"\\.\pipe\LanePivot-";

pub fn verified_runtime() -> io::Result<PathBuf> {
    let mut buffer = std::ptr::null_mut();
    let status = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFilesX64, 0, std::ptr::null_mut(), &mut buffer) };
    if status < 0 || buffer.is_null() {
        return Err(io::Error::other(format!("Could not find the Windows Program Files folder (0x{status:08x}).")));
    }
    let length = (0..).take_while(|&index| unsafe { *buffer.add(index) } != 0).count();
    let folder = OsString::from_wide(unsafe { std::slice::from_raw_parts(buffer, length) });
    unsafe { CoTaskMemFree(buffer.cast()); }
    let install = PathBuf::from(folder).join("ProxyBridge");
    for (name, expected) in [
        ("WinDivert.dll", "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2"),
        ("WinDivert64.sys", "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"),
    ] {
        let contents = fs::read(install.join(name)).map_err(|error| {
            io::Error::other(format!("LanePivot requires the official ProxyBridge Windows installation with WinDivert 2.2.2-A. Could not read {name}: {error}"))
        })?;
        let digest: String = Sha256::digest(contents).iter().map(|byte| format!("{byte:02x}")).collect();
        if digest != expected {
            return Err(io::Error::other(format!("{name} does not match the verified WinDivert 2.2.2-A runtime.")));
        }
    }
    Ok(install.join("WinDivert.dll"))
}

pub fn worker(mut args: impl Iterator<Item = std::ffi::OsString>) -> Result<(), Box<dyn std::error::Error>> {
    use std::{fs::OpenOptions, io::{Read, Write}, os::windows::fs::OpenOptionsExt, sync::{mpsc, Arc}, thread, time::Duration};
    use windows_sys::Win32::Storage::FileSystem::{SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT};

    let pipe = args.next().ok_or("Missing desktop control pipe")?;
    let pipe = pipe.to_str().ok_or("Invalid desktop control pipe")?;
    let suffix = pipe.strip_prefix(PREFIX).ok_or("Invalid desktop control pipe")?;
    if suffix.len() != 32 || !suffix.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("Invalid desktop control pipe".into());
    }
    if args.next().is_some() { return Err("Unexpected desktop worker arguments".into()); }

    let qos = SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;
    let output = OpenOptions::new().write(true).security_qos_flags(qos).open(format!("{pipe}-log"))?;
    let mut control = OpenOptions::new().read(true).security_qos_flags(qos).open(format!("{pipe}-control"))?;
    let mut command = [0];
    control.read_exact(&mut command)?;
    if command[0] != START {
        return Err("The desktop did not authorize engine startup".into());
    }
    // Keep the log pipe alive for the lifetime of the routing engine.
    if unsafe { SetStdHandle((-12i32) as u32, output.as_raw_handle() as isize) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    let initial = read_profile(&mut control)?;
    let metrics = Arc::new(Mutex::new(Metrics::default()));
    let stop_metrics = Arc::clone(&metrics);
    let (updates, incoming) = mpsc::sync_channel(1);
    thread::Builder::new().name("desktop-control".into()).spawn(move || {
        let mut command = [0];
        let exit = loop {
            if control.read_exact(&mut command).is_err() || command[0] == STOP { break 0; }
            if command[0] != UPDATE { break 1; }
            match read_profile(&mut control) {
                Ok(profile) => {
                    if updates.try_send(profile).is_err() {
                        let _ = writeln!(io::stderr(), "{REJECTED}The worker is busy.");
                    }
                }
                Err(error) => {
                    let _ = writeln!(io::stderr(), "{REJECTED}{error}");
                    break 1;
                }
            }
        };
        if let Err(error) = finish_metrics(&stop_metrics) {
            let _ = writeln!(io::stderr(), "Error: {error}");
            std::process::exit(1);
        }
        std::process::exit(exit);
    })?;
    // Keep the output handle alive while reporting failures from startup and capture.
    let run = || -> Result<(), Box<dyn std::error::Error>> {
        let driver = verified_runtime()?;
        let policy = Policy::compile(&initial, None)?.shared();
        let mut current_order = initial.adapter_order;
        metrics.lock().unwrap().apply(&current_order)?;
        if current_order.len() >= 2 { eprintln!("Windows metrics applied to ranked adapters."); }
        let (refresh, dns_requested) = mpsc::sync_channel(1);
        let dns_policy = policy.clone();
        thread::Builder::new().name("route-dns".into()).spawn(move || {
            loop {
                Policy::resolve_domains(&dns_policy);
                if matches!(dns_requested.recv_timeout(Duration::from_secs(60)), Err(mpsc::RecvTimeoutError::Disconnected)) {
                    return;
                }
            }
        })?;
        let (refresh_masks, masks_requested) = mpsc::sync_channel(1);
        let cache_policy = policy.clone();
        thread::Builder::new().name("route-dns-cache".into()).spawn(move || {
            let mut reported_error = false;
            loop {
                let interval = match Policy::refresh_domain_masks(&cache_policy) {
                    Ok(active) => {
                        reported_error = false;
                        if active { 4 } else { 60 }
                    }
                    Err(error) => {
                        if !reported_error {
                            let _ = writeln!(io::stderr(), "DNS: {error}. Wildcard hostname matches are pending.");
                            reported_error = true;
                        }
                        10
                    }
                };
                if matches!(masks_requested.recv_timeout(Duration::from_secs(interval)), Err(mpsc::RecvTimeoutError::Disconnected)) {
                    return;
                }
            }
        })?;
        let settings = policy.clone();
        let update_metrics = Arc::clone(&metrics);
        thread::Builder::new().name("profile-updates".into()).spawn(move || {
            for profile in incoming {
                let previous = settings.read().unwrap().clone();
                let updated = Policy::compile(&profile, Some(&previous)).and_then(|next| {
                    if profile.adapter_order != current_order {
                        update_metrics.lock().unwrap().apply(&profile.adapter_order)?;
                        if profile.adapter_order.len() >= 2 {
                            eprintln!("Windows metrics updated for the new adapter priority.");
                        } else if current_order.len() >= 2 {
                            eprintln!("Windows metrics restored to Automatic.");
                        }
                        current_order = profile.adapter_order;
                    }
                    Ok(next)
                });
                match updated {
                    Ok(next) => {
                        *settings.write().unwrap() = next;
                        eprintln!("{APPLIED}");
                        let _ = refresh.try_send(());
                        let _ = refresh_masks.try_send(());
                    }
                    Err(error) => eprintln!("{REJECTED}{error}"),
                }
            }
        })?;
        crate::windows::capture(&driver, policy, READY)
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run))
        .unwrap_or_else(|_| Err("The routing worker stopped unexpectedly.".into()));
    // Capture can fail after Windows has accepted the metrics.
    let cleanup = finish_metrics(&metrics);
    if let Err(error) = &result { let _ = writeln!(io::stderr(), "Error: {error}"); }
    if let Err(error) = &cleanup { let _ = writeln!(io::stderr(), "Error: {error}"); }
    result.and(cleanup.map_err(Into::into))
}

fn finish_metrics(metrics: &Mutex<Metrics>) -> Result<(), String> {
    use std::{io::Write, thread, time::Duration};
    let mut metrics = metrics.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut result = metrics.finish();
    for _ in 0..2 {
        if result.is_ok() { break; }
        thread::sleep(Duration::from_millis(150));
        result = metrics.finish();
    }
    match result {
        Ok(changed) => {
            if changed { let _ = writeln!(io::stderr(), "Windows metrics restored to Automatic."); }
            Ok(())
        }
        Err(error) => Err(format!("Windows could not restore every managed adapter to Automatic. {error}")),
    }
}

fn read_profile(reader: &mut impl io::Read) -> io::Result<Profile> {
    let mut header = [0; 4];
    reader.read_exact(&mut header)?;
    let length = u32::from_le_bytes(header) as usize;
    if length > MAX_PROFILE_BYTES { return Err(io::Error::new(io::ErrorKind::InvalidData, "Profile is too large.")); }
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes)?;
    Profile::from_settings(&bytes).map_err(io::Error::other)
}
