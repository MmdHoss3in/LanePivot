#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod platform;
mod import_rules;
mod workspace;
mod updates;
mod diagnostics;
mod health;
#[path = "../../../src/profile.rs"]
#[allow(dead_code)] // The GUI validates criteria. Only the worker matches packets.
mod profile;

use profile::{Profile, APPLIED, MAX_PROFILE_BYTES, READY, REJECTED, START, STOP, STOPPED, UPDATE};
use workspace::{Workspace, MAX_WORKSPACE_BYTES};
use serde::Serialize;
use std::{
    collections::VecDeque,
    fs::{self, File},
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::{mpsc, Arc, Mutex},
    thread,
    time::Duration,
};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Manager, State,
};

const LOG_LIMIT: usize = 300;

#[derive(Clone, Copy, Default, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Status { #[default] Stopped, Starting, Running, Stopping, Error }

#[derive(Clone, Serialize)]
struct Log { id: u64, line: String }

#[derive(Clone, Default, Serialize)]
struct Runtime {
    state: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    logs: VecDeque<Log>,
    unavailable: usize,
    unreachable: usize,
    udp_drops: [u64; 3],
    limited_tcp: bool,
}

#[derive(Default)]
struct Inner {
    runtime: Runtime,
    generation: u64,
    sequence: u64,
    writer: Option<File>,
    pending: Option<mpsc::SyncSender<Result<(), String>>>,
    worker_active: bool,
    stopped_cleanly: bool,
    quitting: bool,
    diagnostics: Option<diagnostics::Diagnostics>,
}

impl Inner {
    fn push(&mut self, line: String) {
        if line == READY {
            if self.runtime.state == Status::Starting { self.runtime.state = Status::Running; }
            self.lifecycle("Routing is ready.".into());
        } else if line == STOPPED {
            self.stopped_cleanly = true;
            self.record("Routing worker reached the end of cleanup.");
        } else if line == APPLIED {
            if let Some(reply) = self.pending.take() { let _ = reply.send(Ok(())); }
            self.log("Routing rules updated.".into());
        } else if let Some(error) = line.strip_prefix(REJECTED) {
            if let Some(reply) = self.pending.take() { let _ = reply.send(Err(error.into())); }
        } else {
            if let Some(value) = line.strip_prefix("Unavailable routes: ") {
                if let Ok(count) = value.parse() {
                    if self.runtime.unavailable == count { return; }
                    self.runtime.unavailable = count;
                }
            }
            if let Some(value) = line.strip_prefix("Unreachable proxy endpoints: ") {
                if let Ok(count) = value.parse() { self.runtime.unreachable = count; }
            }
            if let Some(value) = line.strip_prefix("UDP drops: ") {
                let values: Vec<u64> = value.split_whitespace().filter_map(|v| v.parse().ok()).collect();
                if let Ok(counts) = values.try_into() { self.runtime.udp_drops = counts; }
            }
            if line.contains("TCP relay unavailable:") { self.runtime.limited_tcp = true; }
            if let Some(error) = line.strip_prefix("Error: ") { self.runtime.error = Some(error.into()); }
            if diagnostics::is_worker_diagnostic(&line) { self.record(&line); }
            self.log(line);
        }
    }

    fn log(&mut self, line: String) {
        self.sequence += 1;
        if self.runtime.logs.len() == LOG_LIMIT { self.runtime.logs.pop_front(); }
        self.runtime.logs.push_back(Log { id: self.sequence, line });
    }

    fn record(&self, line: &str) {
        if let Some(log) = self.diagnostics.as_ref() { let _ = log.record(line); }
    }

    fn lifecycle(&mut self, line: String) {
        self.record(&line);
        self.log(line);
    }

    fn fail(&mut self, error: String) {
        self.writer = None;
        self.pending = None;
        self.runtime.state = Status::Error;
        self.lifecycle(format!("Error: {error}"));
        self.runtime.error = Some(error);
    }

    fn stop(&mut self) -> Result<(), String> {
        if self.runtime.state != Status::Running { return Err("The engine is not running.".into()); }
        let mut writer = self.writer.take().ok_or("The engine control pipe is unavailable.")?;
        let _ = writer.write_all(&[STOP]);
        // Either the stop byte or a closed control pipe ends the worker.
        self.pending = None;
        self.runtime.state = Status::Stopping;
        self.lifecycle("Stop requested.".into());
        Ok(())
    }

    fn finish_worker(&mut self, exited: bool) {
        self.record(if exited { "Routing worker exited." } else { "Could not confirm routing worker exit." });
        match self.runtime.state {
            Status::Stopping if exited && self.stopped_cleanly && self.runtime.error.is_none() => {
                self.runtime.state = Status::Stopped;
                self.lifecycle("Routing stopped after driver and adapter cleanup.".into());
            }
            Status::Error => {}
            state => {
                let fallback = if state == Status::Stopping {
                    "The routing worker exited before confirming cleanup."
                } else {
                    "The routing worker closed its log unexpectedly."
                };
                self.fail(self.runtime.error.clone().unwrap_or_else(|| fallback.into()));
            }
        }
    }
}

#[derive(Default, Clone)]
struct Engine {
    state: Arc<Mutex<Inner>>,
    save_lock: Arc<Mutex<()>>,
}

#[derive(Serialize)]
struct Dashboard {
    workspace: Workspace,
    adapters: Vec<platform::Adapter>,
    runtime: Runtime,
}

fn message(error: impl std::fmt::Display) -> String { error.to_string() }

fn profile_path(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    Ok(app.path().app_config_dir().map_err(message)?.join("rules.json"))
}

fn load(path: &Path) -> Result<Workspace, String> {
    match fs::read(path) {
        Ok(bytes) => Workspace::from_settings(&bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Workspace::default()),
        Err(error) => Err(message(error)),
    }
}

fn migrate_legacy_settings(path: &Path, legacy: &Path) -> Result<(), String> {
    if path.exists() { return Ok(()); }
    let bytes = match fs::read(legacy) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("Could not read the previous settings: {error}")),
    };
    let workspace = Workspace::from_settings(&bytes)?;
    let parent = path.parent().ok_or("Missing settings directory.")?;
    fs::create_dir_all(parent).map_err(message)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(message)?;
    serde_json::to_writer(&mut temporary, &workspace).map_err(message)?;
    temporary.as_file().sync_all().map_err(message)?;
    match temporary.persist_noclobber(path) {
        Ok(_) => Ok(()),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(format!("Could not migrate the previous settings: {}", error.error)),
    }
}

fn encode(profile: &Profile) -> Result<Vec<u8>, String> {
    let bytes = serde_json::to_vec(profile).map_err(message)?;
    if bytes.len() > MAX_PROFILE_BYTES { return Err("The routing profile is too large.".into()); }
    Ok(bytes)
}

fn send_profile(writer: &mut File, command: u8, profile: &[u8]) -> io::Result<()> {
    let mut frame = Vec::with_capacity(profile.len() + 5);
    frame.push(command);
    frame.extend_from_slice(&(profile.len() as u32).to_le_bytes());
    frame.extend_from_slice(profile);
    writer.write_all(&frame)
}

#[tauri::command]
fn dashboard(app: tauri::AppHandle, engine: State<'_, Engine>) -> Result<Dashboard, String> {
    Ok(Dashboard { workspace: load(&profile_path(&app)?)?, adapters: list_adapters()?, runtime: runtime_snapshot(engine) })
}

#[tauri::command]
fn runtime_snapshot(engine: State<'_, Engine>) -> Runtime {
    engine.state.lock().unwrap().runtime.clone()
}

#[tauri::command]
fn list_adapters() -> Result<Vec<platform::Adapter>, String> {
    platform::adapters().map_err(message)
}

#[tauri::command]
async fn pick_executable(window: tauri::WebviewWindow) -> Result<Option<String>, String> {
    let hwnd = window.hwnd().map_err(message)?.0 as isize;
    tauri::async_runtime::spawn_blocking(move || platform::pick_executable(hwnd).map_err(message)).await.map_err(message)?
}

#[tauri::command]
fn open_diagnostic_log(engine: State<'_, Engine>) -> Result<(), String> {
    let path = {
        let inner = engine.state.lock().unwrap();
        let log = inner.diagnostics.as_ref().ok_or("The diagnostic log directory is unavailable.")?;
        if !log.path().is_file() { log.record("No routing diagnostics have been recorded yet.").map_err(message)?; }
        log.path().to_path_buf()
    };
    platform::open_diagnostic_file(&path).map_err(message)
}

fn apply_live(engine: &Engine, profile: &[u8]) -> Result<bool, String> {
    let response = {
        let mut inner = engine.state.lock().unwrap();
        match inner.runtime.state {
            Status::Stopped | Status::Error => return Ok(false),
            Status::Starting | Status::Stopping => return Err("Wait for the current routing operation to finish.".into()),
            Status::Running => {}
        }
        let (reply, response) = mpsc::sync_channel(1);
        let writer = inner.writer.as_mut().ok_or("The worker control pipe is unavailable.")?;
        if let Err(error) = send_profile(writer, UPDATE, profile) {
            let error = format!("Could not update the routing worker: {error}");
            inner.fail(error.clone());
            return Err(error);
        }
        inner.pending = Some(reply);
        response
    };
    match response.recv_timeout(Duration::from_secs(25)) {
        Ok(result) => result.map(|()| true),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err("The routing worker stopped before applying the profile.".into()),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            let mut inner = engine.state.lock().unwrap();
            let error = "The worker did not confirm the changes. Routing stopped and the saved profile was kept.".to_owned();
            let _ = inner.stop();
            inner.fail(error.clone());
            Err(error)
        }
    }
}

#[tauri::command]
async fn save_workspace(app: tauri::AppHandle, engine: State<'_, Engine>, workspace: Workspace) -> Result<Workspace, String> {
    let path = profile_path(&app)?;
    let engine = engine.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _save = engine.save_lock.lock().unwrap();
        let previous = load(&path)?;
        persist_workspace(&path, &engine, &previous, workspace)
    }).await.map_err(message)?
}

fn persist_workspace(path: &Path, engine: &Engine, previous: &Workspace, mut workspace: Workspace) -> Result<Workspace, String> {
    if previous.revision != workspace.revision { return Err("Settings changed. Reopen LanePivot before trying again.".into()); }
    workspace.revision = workspace.revision.checked_add(1).ok_or("The profile revision limit was reached.")?;
    workspace.normalize()?;
    let profile = workspace.routing_profile()?;
    let previous_profile = previous.routing_profile()?;
    let bytes = serde_json::to_vec(&workspace).map_err(message)?;
    if bytes.len() > MAX_WORKSPACE_BYTES { return Err("The collection of profiles and proxies is too large.".into()); }
    let parent = path.parent().ok_or("Missing settings directory.")?;
    fs::create_dir_all(parent).map_err(message)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(message)?;
    temporary.write_all(&bytes).map_err(message)?;
    temporary.as_file().sync_all().map_err(message)?;
    let routing_changed = previous_profile.rules != profile.rules || previous_profile.adapter_order != profile.adapter_order ||
        previous_profile.default_to_primary != profile.default_to_primary;
    let applied = routing_changed && apply_live(engine, &encode(&profile)?)?;
    if let Err(error) = temporary.persist(path) {
        if applied && encode(&previous_profile).and_then(|bytes| apply_live(engine, &bytes)).is_err() {
            let _ = engine.state.lock().unwrap().stop();
        }
        return Err(format!("Could not save the routing profile: {}", error.error));
    }
    Ok(workspace)
}

#[derive(Serialize)]
struct ImportResult {
    workspace: Workspace,
    report: import_rules::ImportReport,
}

#[tauri::command]
async fn list_import_profiles(app: tauri::AppHandle, source: import_rules::Source) -> Result<Vec<import_rules::SavedProfile>, String> {
    let directory = app.path().config_dir().map_err(message)?;
    tauri::async_runtime::spawn_blocking(move || import_rules::saved_profiles(&directory, source)).await.map_err(message)
}

#[tauri::command]
async fn import_profile(app: tauri::AppHandle, engine: State<'_, Engine>, source: import_rules::Source, selected: String, revision: u32) -> Result<ImportResult, String> {
    let directory = app.path().config_dir().map_err(message)?;
    let path = profile_path(&app)?;
    let engine = engine.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _save = engine.save_lock.lock().unwrap();
        let previous = load(&path)?;
        if previous.revision != revision { return Err("Settings changed. Reopen LanePivot before importing.".into()); }
        let mut profile = previous.routing_profile()?;
        let report = import_rules::merge(&directory, source, &selected, &mut profile)?;
        let workspace = if report.added != 0 {
            let mut workspace = previous.clone();
            workspace.replace_active_rules(profile.rules)?;
            persist_workspace(&path, &engine, &previous, workspace)?
        } else { previous };
        Ok(ImportResult { workspace, report })
    }).await.map_err(message)?
}

fn run_worker(engine: &Engine, helper: &Path, profile: &[u8], generation: u64) -> Result<(), String> {
    health::run_check(helper, &["--check-desktop-runtime"])?;
    {
        let mut inner = engine.state.lock().unwrap();
        if inner.generation != generation { return Ok(()); }
        if inner.quitting { return Ok(()); }
        inner.lifecycle(format!("Starting LanePivot {} with bundled WinDivert 2.2.2-A.", env!("CARGO_PKG_VERSION")));
    }
    let (mut server, name) = platform::Server::create().map_err(|error| format!("Could not create the worker pipes: {error}"))?;
    let process = platform::start_worker(helper, &["--desktop-worker".into(), name])
        .map_err(|error| match error.raw_os_error() {
            Some(5) => "Windows denied access to the routing worker. Check installation permissions and Windows Security protection history, then repair LanePivot with Setup.".into(),
            _ => format!("Could not launch the routing worker: {error}"),
        })?;
    engine.state.lock().unwrap().record(&format!("Routing worker PID {} launched.", platform::worker_id(&process)));
    let handshake = server.connect(&process).map_err(|error| format!("Could not connect to the routing worker: {error}"))
        .and_then(|()| send_profile(&mut server.control, START, profile).map_err(|error| format!("Could not send startup rules: {error}")));
    if let Err(error) = handshake {
        drop(server);
        let _ = platform::worker_exited(&process, u32::MAX);
        return Err(error);
    }
    {
        let mut inner = engine.state.lock().unwrap();
        if inner.generation != generation { return Ok(()); }
        if inner.quitting { drop(server.control); } else { inner.writer = Some(server.control); }
    }
    let watchdog = engine.clone();
    let _ = thread::Builder::new().name("engine-readiness".into()).spawn(move || {
        thread::sleep(Duration::from_secs(25));
        let mut inner = watchdog.state.lock().unwrap();
        if inner.generation == generation && inner.runtime.state == Status::Starting {
            inner.fail("The engine did not finish starting in time.".into());
        }
    });
    for line in BufReader::new(server.log).lines() {
        let Ok(line) = line else { break; };
        let mut inner = engine.state.lock().unwrap();
        if inner.generation != generation { return Ok(()); }
        inner.push(line);
    }
    {
        let mut inner = engine.state.lock().unwrap();
        if inner.generation != generation { return Ok(()); }
        inner.writer = None;
        inner.pending = None;
    }
    let exited = platform::worker_exited(&process, u32::MAX);
    let mut inner = engine.state.lock().unwrap();
    if inner.generation == generation {
        inner.finish_worker(exited);
    }
    Ok(())
}

#[tauri::command]
fn start_engine(app: tauri::AppHandle, engine: State<'_, Engine>) -> Result<(), String> {
    let _save = engine.save_lock.try_lock().map_err(|_| "Wait for the profile to finish saving.")?;
    let mut inner = engine.state.lock().unwrap();
    if inner.worker_active || inner.quitting {
        return Err("The engine is already active.".into());
    }
    let profile = load(&profile_path(&app)?)?.routing_profile()?;
    profile.validate()?;
    if profile.adapter_order.is_empty() && !profile.rules.iter().any(|rule| rule.enabled) {
        return Err("Add a ranked adapter or enable a routing rule before starting.".into());
    }
    let profile = encode(&profile)?;
    let helper = app.path().resource_dir().map_err(message)?.join("engine").join("lanepivot.exe");
    if !helper.is_file() { return Err("The LanePivot engine is missing. Reinstall LanePivot.".into()); }
    inner.generation += 1;
    let generation = inner.generation;
    inner.worker_active = true;
    inner.stopped_cleanly = false;
    inner.runtime = Runtime { state: Status::Starting, ..Runtime::default() };
    inner.record(&format!("Start requested for routing session {generation}."));
    let worker_engine = engine.inner().clone();
    let result = thread::Builder::new().name("engine-session".into()).spawn(move || {
        let result = run_worker(&worker_engine, &helper, &profile, generation);
        let mut inner = worker_engine.state.lock().unwrap();
        if inner.generation == generation {
            inner.worker_active = false;
            if let Err(error) = result { inner.fail(error); }
        }
    });
    if let Err(error) = result {
        inner.worker_active = false;
        inner.fail(message(error));
        return Err("Could not start the routing worker.".into());
    }
    Ok(())
}

#[tauri::command]
fn stop_engine(engine: State<'_, Engine>) -> Result<(), String> {
    engine.state.lock().unwrap().stop()
}

fn request_quit(app: &tauri::AppHandle) {
    let engine = app.state::<Engine>().inner().clone();
    {
        let mut inner = engine.state.lock().unwrap();
        if inner.quitting { return; }
        inner.quitting = true;
        inner.record("Quit requested from the system tray.");
        if !inner.worker_active {
            drop(inner);
            app.exit(0);
            return;
        }
        inner.runtime.state = Status::Stopping;
        inner.writer = None;
        inner.pending = None;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let _ = tauri::async_runtime::spawn_blocking(move || {
            while engine.state.lock().unwrap().worker_active {
                thread::sleep(Duration::from_millis(100));
            }
        }).await;
        app.exit(0);
    });
}

fn restore_window(app: &tauri::AppHandle) {
    if let Some(hwnd) = app.get_webview_window("main").and_then(|window| window.hwnd().ok()) {
        platform::restore_tray_window(hwnd.0 as isize);
    }
}

fn main() {
    let startup = std::env::var_os("LOCALAPPDATA").map(|folder| diagnostics::Diagnostics::new(
        PathBuf::from(folder).join("com.lanepivot.desktop/logs/diagnostics.log")));
    if let Some(log) = &startup { let _ = log.record(concat!("Opening LanePivot ", env!("CARGO_PKG_VERSION"), ".")); }
    if let Err(error) = tauri::webview_version() {
        health::startup_error(&startup, &format!("Microsoft Edge WebView2 Runtime is unavailable. Run LanePivot offline setup to install it.\n{error}"));
        return;
    }
    let result = tauri::Builder::default()
        .manage(Engine::default())
        .manage(updates::UpdateState::default())
        .setup(|app| {
            let handle = app.handle();
            if let Ok(folder) = app.path().app_log_dir() {
                handle.state::<Engine>().state.lock().unwrap().diagnostics = Some(diagnostics::Diagnostics::new(folder.join("diagnostics.log")));
            }
            if let Ok(path) = profile_path(handle) {
                if let Some(roaming) = path.parent().and_then(Path::parent) {
                    if let Err(error) = migrate_legacy_settings(&path, &roaming.join("com.routeforge.desktop/rules.json")) {
                        handle.state::<Engine>().state.lock().unwrap().fail(error);
                    }
                }
            }
            let window = app.get_webview_window("main").ok_or("Missing LanePivot window")?;
            platform::install_close_to_tray(window.hwnd()?.0 as isize)?;
            let show = MenuItem::with_id(app, "show", "Show", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &quit])?;
            let icon = app.default_window_icon().cloned().ok_or("Missing LanePivot tray icon")?;
            TrayIconBuilder::with_id("lanepivot").icon(icon).tooltip("LanePivot").menu(&menu).show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "show" => restore_window(app),
                    "quit" => request_quit(app),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if matches!(event,
                        TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } |
                        TrayIconEvent::DoubleClick { button: MouseButton::Left, .. }
                    ) {
                        restore_window(tray.app_handle());
                    }
                }).build(app)?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            health::check_installation, health::test_proxy, health::export_diagnostics,
            dashboard, runtime_snapshot, list_adapters, save_workspace, start_engine, stop_engine, pick_executable, open_diagnostic_log,
            list_import_profiles, import_profile, updates::check_startup_update, updates::install_update
        ])
        .run(tauri::generate_context!());
    if let Err(error) = result {
        health::startup_error(&startup, &format!("Could not open LanePivot. Run Setup to repair the installation.\n{error}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_survive_gui_exit_without_recording_connections() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("diagnostics.log");
        let mut inner = Inner {
            diagnostics: Some(diagnostics::Diagnostics::new(path.clone())),
            ..Inner::default()
        };
        inner.runtime.state = Status::Stopping;
        inner.push("TCP Discord → 203.0.113.1:443".into());
        inner.push("WinDivertShutdown(RECV) succeeded.".into());
        inner.push(STOPPED.into());
        inner.finish_worker(true);
        drop(inner);
        let log = fs::read_to_string(path).unwrap();
        assert!(log.contains("Z WinDivertShutdown(RECV) succeeded."));
        assert!(log.contains("Routing stopped after driver and adapter cleanup."));
        assert!(!log.contains("203.0.113.1"));
    }

    #[test]
    fn stop_completes_only_after_clean_confirmation_and_worker_exit() {
        for (confirm, exited) in [(false, true), (true, false), (true, true)] {
            let mut inner = Inner::default();
            inner.runtime.state = Status::Stopping;
            if confirm { inner.push(STOPPED.into()); }
            assert!(inner.runtime.state == Status::Stopping);
            inner.finish_worker(exited);
            assert!(inner.runtime.state == if confirm && exited { Status::Stopped } else { Status::Error });
        }
    }

    #[test]
    fn migration_copies_legacy_settings_once() {
        let directory = tempfile::tempdir().unwrap();
        let old = directory.path().join("old/rules.json");
        let new = directory.path().join("new/rules.json");
        fs::create_dir_all(old.parent().unwrap()).unwrap();
        let original = br#"{"discord":true,"proxy":"socks5://127.0.0.1:10808","edge":false,"adapter":"Ethernet"}"#;
        fs::write(&old, original).unwrap();
        migrate_legacy_settings(&new, &old).unwrap();
        let saved = fs::read(&new).unwrap();
        assert_eq!(fs::read(&old).unwrap(), original);
        assert_eq!(load(&new).unwrap().routing_profile().unwrap().rules.len(), 1);
        fs::write(&old, "{}").unwrap();
        migrate_legacy_settings(&new, &old).unwrap();
        assert_eq!(fs::read(&new).unwrap(), saved);
    }

    #[test]
    fn a_profile_switch_is_saved_and_rejects_an_outdated_editor() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("rules.json");
        let engine = Engine::default();
        let previous = load(&file).unwrap();
        let mut next = previous.clone();
        next.profiles.push(workspace::NamedProfile { id: "games".into(), name: "Games".into(), rules: Vec::new() });
        next.active_profile = "games".into();
        let saved = persist_workspace(&file, &engine, &previous, next.clone()).unwrap();
        assert_eq!(saved.revision, 1);
        let read = load(&file).unwrap();
        assert_eq!(read.active_profile, "games");
        assert_eq!(read.profiles.len(), 2);
        assert!(persist_workspace(&file, &engine, &read, next).is_err());
        assert_eq!(load(&file).unwrap().active_profile, "games");
    }
}
