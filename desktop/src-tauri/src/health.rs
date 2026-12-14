use super::{diagnostics::Diagnostics, load, message, platform, profile_path, updates, Engine, Runtime};
use std::{fs, os::windows::process::CommandExt, path::{Path, PathBuf}, process::{Command, Stdio}, time::{Duration, Instant}};
use tauri::{Manager, State};

pub(super) fn startup_error(log: &Option<Diagnostics>, reason: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    if let Some(log) = log { let _ = log.record(reason); }
    let title: Vec<_> = "LanePivot startup\0".encode_utf16().collect();
    let text: Vec<_> = reason.encode_utf16().chain([0]).collect();
    unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_ICONERROR | MB_OK); }
}

fn helper(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    Ok(app.path().resource_dir().map_err(message)?.join("engine/lanepivot.exe"))
}

pub(super) fn run_check(path: &Path, args: &[&str]) -> Result<String, String> {
    let repair = "LanePivot engine missing or damaged. Run Setup again to repair it.";
    if !fs::symlink_metadata(path).is_ok_and(|f| f.is_file() && f.len() < 64 * 1024 * 1024)
        || updates::sha256(&fs::read(path).map_err(|_| repair)?) != env!("LANEPIVOT_WORKER_SHA256") {
        return Err(repair.into());
    }
    let mut child = Command::new(path).args(args).creation_flags(0x0800_0000)
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().map_err(|e| format!("Could not launch engine check. Check Windows Security protection history and repair LanePivot. {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(22);
    while child.try_wait().map_err(message)?.is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Check timed out. Check DNS and proxy availability.".into());
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    let output = child.wait_with_output().map_err(message)?;
    if !output.status.success() {
        let error = String::from_utf8_lossy(&output.stderr);
        return Err(if error.trim().is_empty() { format!("Engine check failed ({}). Run Setup to repair LanePivot.", output.status) }
            else { error.trim().trim_start_matches("Error: ").to_owned() });
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

#[tauri::command]
pub(super) async fn check_installation(app: tauri::AppHandle) -> Result<String, String> {
    let path = helper(&app)?;
    tauri::async_runtime::spawn_blocking(move || {
        run_check(&path, &["--check-desktop-runtime"])?;
        Ok(format!("LanePivot {} · WebView2 {} · Engine and WinDivert files verified", env!("CARGO_PKG_VERSION"), tauri::webview_version().map_err(message)?))
    }).await.map_err(message)?
}

#[tauri::command]
pub(super) async fn test_proxy(app: tauri::AppHandle, id: String) -> Result<String, String> {
    let path = helper(&app)?;
    let proxy = load(&profile_path(&app)?)?.proxies.into_iter().find(|p| p.id == id).ok_or("Select a saved proxy.")?;
    super::profile::proxy_parts(&proxy.url)?;
    tauri::async_runtime::spawn_blocking(move || run_check(&path, &["--test-proxy", &proxy.url])).await.map_err(message)?
}

// Allowlist aggregate fields only. Never copy raw worker messages or configuration.
fn report(runtime: &Runtime, verified: bool, adapters: Option<usize>, webview: &str) -> String {
    format!("LanePivot {} ({})\nWebView2 {}\nEngine and WinDivert integrity passed: {}\nRouting state: {}\nActive adapters: {}\nUnavailable routes: {}\nUnreachable proxy endpoints: {}\nLimited TCP support: {}\nUDP drops (capacity, queue, unavailable): {:?}\n",
        env!("CARGO_PKG_VERSION"), std::env::consts::ARCH, webview,
        verified, serde_json::to_string(&runtime.state).unwrap_or_default(), adapters.map_or("unknown".into(), |n| n.to_string()),
        runtime.unavailable, runtime.unreachable, runtime.limited_tcp, runtime.udp_drops)
}

#[tauri::command]
pub(super) async fn export_diagnostics(app: tauri::AppHandle, engine: State<'_, Engine>) -> Result<String, String> {
    let path = helper(&app)?;
    let folder = app.path().app_log_dir().map_err(message)?;
    let runtime = engine.state.lock().unwrap().runtime.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let verified = run_check(&path, &["--check-desktop-runtime"]).is_ok();
        let body = report(&runtime, verified, platform::adapters().ok().map(|list| list.len()), &tauri::webview_version().unwrap_or_default());
        fs::create_dir_all(&folder).map_err(message)?;
        let file = tempfile::Builder::new().prefix("LanePivot-report-").suffix(".txt").tempfile_in(&folder).map_err(message)?;
        use std::io::Write;
        file.as_file().write_all(body.as_bytes()).map_err(message)?;
        let (_, path) = file.keep().map_err(message)?;
        platform::open_diagnostic_file(&path).map_err(message)?;
        Ok(path.display().to_string())
    }).await.map_err(message)?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn report_excludes_connection_details_and_errors() {
        let mut inner = crate::Inner::default();
        inner.push("Error: private-path".into());
        inner.push("TCP account.exe → 203.0.113.1".into());
        inner.push("UDP drops: 9 capacity, 2 queue full, 1 unavailable".into());
        let text = report(&inner.runtime, true, Some(2), "test");
        assert!(text.contains("[9, 2, 1]"));
        assert!(!text.contains("203.0.") && !text.contains("account") && !text.contains("private"));
    }
}
