use std::{fs, io, os::windows::io::AsRawHandle, path::{Path, PathBuf}};
use crate::{
    profile::{Profile, APPLIED, MAX_PROFILE_BYTES, READY, REJECTED, START, STOP, STOPPED, UPDATE},
    windows::{CaptureStop, metrics::Metrics, policy::Policy},
};
use std::sync::Mutex;

#[link(name = "kernel32")]
extern "system" {
    fn SetStdHandle(kind: u32, handle: isize) -> i32;
}

pub const PREFIX: &str = r"\\.\pipe\LanePivot-";

pub fn bundled_runtime() -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let directory = exe.parent().ok_or_else(|| io::Error::other("Could not find the LanePivot engine directory."))?;
    runtime_in(directory)
}

fn runtime_in(directory: &Path) -> io::Result<PathBuf> {
    use sha2::{Digest, Sha256};
    // Keep the DLL and signed driver together beside the worker. WinDivert
    // locates its driver relative to the DLL when it opens the first handle.
    for (name, expected) in [
        ("WinDivert.dll", "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2"),
        ("WinDivert64.sys", "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"),
    ] {
        let path = directory.join(name);
        let valid = fs::symlink_metadata(&path).is_ok_and(|entry| entry.is_file() && entry.len() <= 1024 * 1024)
            && fs::read(&path).is_ok_and(|bytes| {
                Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect::<String>() == expected
            });
        if !valid {
            return Err(io::Error::other(format!("LanePivot's {name} is missing, unreadable or damaged. Run LanePivot Setup again and select Add/Reinstall components to repair it.")));
        }
    }
    Ok(directory.join("WinDivert.dll"))
}

#[cfg(test)]
#[test]
fn corrupt_runtime_fails_before_driver_loading() {
    let path = std::env::temp_dir().join(format!("LanePivot-invalid-runtime-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    fs::write(path.join("WinDivert.dll"), b"invalid").unwrap();
    let error = runtime_in(&path).unwrap_err().to_string();
    fs::remove_file(path.join("WinDivert.dll")).unwrap();
    fs::remove_dir(path).unwrap();
    assert!(error.contains("WinDivert.dll") && error.contains("repair"));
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
    let stop = Arc::new(CaptureStop::default());
    let control_stop = Arc::clone(&stop);
    let (updates, incoming) = mpsc::sync_channel(1);
    let control_thread = thread::Builder::new().name("desktop-control".into()).spawn(move || {
        let mut command = [0];
        let result = loop {
            if control.read_exact(&mut command).is_err() || command[0] == STOP { break Ok(()); }
            if command[0] != UPDATE { break Err(io::Error::other("Invalid routing control command.")); }
            match read_profile(&mut control) {
                Ok(profile) => {
                    if updates.try_send(profile).is_err() {
                        let _ = writeln!(io::stderr(), "{REJECTED}The worker is busy.");
                    }
                }
                Err(error) => {
                    let _ = writeln!(io::stderr(), "{REJECTED}{error}");
                    break Err(error);
                }
            }
        };
        drop(updates);
        control_stop.request();
        result
    })?;
    // Keep the output handle alive while reporting failures from startup and capture.
    let run = || -> Result<(), Box<dyn std::error::Error>> {
        if stop.requested() { return Ok(()); }
        let driver = bundled_runtime()?;
        let policy = Policy::compile(&initial, None)?.prepare().shared();
        if stop.requested() { return Ok(()); }
        let mut current_order = policy.read().unwrap().metric_order(&initial);
        if initial.adapter_order.len() >= 2 && current_order.is_empty() {
            eprintln!("Windows metrics paused until all ranked adapters are available.");
        }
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
                        if active { 2 } else { 60 }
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
        let update_stop = Arc::clone(&stop);
        let update_thread = thread::Builder::new().name("profile-updates".into()).spawn(move || {
            let mut active = initial;
            let mut checked = std::time::Instant::now();
            while !update_stop.requested() {
                let (profile, automatic) = match incoming.recv_timeout(Duration::from_millis(100)) {
                    Ok(profile) => (profile, false),
                    Err(mpsc::RecvTimeoutError::Timeout) if checked.elapsed() >= Duration::from_secs(5) => {
                        checked = std::time::Instant::now();
                        let previous = settings.read().unwrap().clone();
                        if !previous.needs_refresh() { continue; }
                        (active.clone(), true)
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => return,
                };
                let previous = settings.read().unwrap().clone();
                let updated = Policy::compile(&profile, Some(&previous)).and_then(|next| {
                    let next = if automatic { next } else { next.prepare() };
                    if update_stop.requested() { return Err("Routing is stopping.".into()); }
                    let order = next.metric_order(&profile);
                    if order != current_order {
                        update_metrics.lock().unwrap().apply(&order)?;
                        if order.len() >= 2 {
                            eprintln!("Windows metrics updated for the new adapter priority.");
                        } else if current_order.len() >= 2 {
                            eprintln!("Windows metrics restored to Automatic.");
                        }
                        current_order = order;
                    }
                    Ok(next)
                });
                match updated {
                    Ok(next) => {
                        next.report_health();
                        *settings.write().unwrap() = next;
                        active = profile;
                        if automatic { continue; }
                        eprintln!("{APPLIED}");
                        let _ = refresh.try_send(());
                        let _ = refresh_masks.try_send(());
                    }
                    Err(error) if automatic => eprintln!("Could not refresh adapters: {error}"),
                    Err(error) => eprintln!("{REJECTED}{error}"),
                }
            }
        })?;
        let captured = crate::windows::capture(&driver, policy, READY, &stop);
        stop.request();
        let updated = update_thread.join().map_err(|_| io::Error::other("The routing profile worker panicked."));
        captured.and(updated.map_err(Into::into))
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run))
        .unwrap_or_else(|_| Err("The routing worker stopped unexpectedly.".into()));
    // Capture can fail after Windows has accepted the metrics.
    let cleanup = finish_metrics(&metrics);
    let result = result.and_then(|()| {
        control_thread.join().map_err(|_| io::Error::other("The routing control worker panicked."))??;
        Ok(())
    });
    if let Err(error) = &result { let _ = writeln!(io::stderr(), "Error: {error}"); }
    if let Err(error) = &cleanup { let _ = writeln!(io::stderr(), "Error: {error}"); }
    result.and(cleanup.map_err(Into::into))?;
    let _ = writeln!(io::stderr(), "{STOPPED}");
    Ok(())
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
