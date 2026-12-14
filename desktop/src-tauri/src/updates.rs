use crate::{load, platform, profile_path, Engine, Status};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::c_void, fs::{self, File, OpenOptions}, io::{self, Read, Write},
    os::windows::fs::OpenOptionsExt, ptr::{null, null_mut}, sync::Mutex,
    thread, time::{Duration, Instant},
};
use tauri::State;
use url::Url;
use windows_sys::Win32::Networking::WinHttp::*;

const REPOSITORY: &str = "MmdHoss3in/LanePivot";
const MAX_METADATA: usize = 1024 * 1024;
const MAX_INSTALLER: usize = 64 * 1024 * 1024;

#[derive(Default)]
pub(crate) struct UpdateState(Mutex<Session>);

#[derive(Default)]
struct Session {
    checked: bool,
    installing: bool,
    available: Option<Release>,
}

#[derive(Clone)]
struct Release {
    version: String,
    url: Url,
    size: usize,
    digest: String,
}

#[derive(Serialize)]
pub(crate) struct UpdateNotice { version: String }

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<GitHubAsset>,
}

#[derive(Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
    state: String,
    size: usize,
    digest: Option<String>,
}

#[tauri::command]
pub(crate) async fn check_startup_update(app: tauri::AppHandle, state: State<'_, UpdateState>) -> Result<Option<UpdateNotice>, String> {
    {
        let mut session = state.0.lock().unwrap();
        if session.checked { return Ok(None); }
        session.checked = true;
    }
    let path = profile_path(&app)?;
    let release = tauri::async_runtime::spawn_blocking(move || {
        let preferences = load(&path).ok()?;
        if !preferences.check_updates_on_startup { return None; }
        let url = Url::parse(&format!("https://api.github.com/repos/{REPOSITORY}/releases/latest")).ok()?;
        let body = fetch(url, false, MAX_METADATA, Duration::from_secs(8)).ok()?;
        let current = Version::parse(env!("CARGO_PKG_VERSION")).ok()?;
        let release = available_release(&body, &current)?;
        if preferences.dismissed_update.as_deref() == Some(&release.version) { return None; }
        Some(release)
    }).await.ok().flatten();
    let Some(release) = release else { return Ok(None); };
    let notice = UpdateNotice { version: release.version.clone() };
    state.0.lock().unwrap().available = Some(release);
    Ok(Some(notice))
}

#[tauri::command]
pub(crate) async fn install_update(app: tauri::AppHandle, state: State<'_, UpdateState>, engine: State<'_, Engine>, version: String) -> Result<(), String> {
    let release = {
        let mut session = state.0.lock().unwrap();
        if session.installing { return Err("An update is already in progress.".into()); }
        let release = session.available.clone().filter(|release| release.version == version)
            .ok_or("This update is no longer available for this session.")?;
        session.installing = true;
        release
    };
    let engine = engine.inner().clone();
    let result = tauri::async_runtime::spawn_blocking(move || download_and_launch(&release, &engine))
        .await.map_err(|_| "The update task was interrupted.".to_owned()).and_then(|result| result);
    state.0.lock().unwrap().installing = false;
    result?;
    app.exit(0);
    Ok(())
}

fn available_release(json: &[u8], current: &Version) -> Option<Release> {
    let release: GitHubRelease = serde_json::from_slice(json).ok()?;
    if release.draft || release.prerelease { return None; }
    let version = Version::parse(release.tag_name.strip_prefix('v').unwrap_or(&release.tag_name)).ok()?;
    if version <= *current || !version.pre.is_empty() || !version.build.is_empty() { return None; }
    let asset_name = format!("LanePivot_{version}_x64-setup.exe");
    let asset = release.assets.into_iter().find(|asset| {
        asset.name == asset_name && asset.state == "uploaded" && (1..=MAX_INSTALLER).contains(&asset.size)
    })?;
    let expected = format!("https://github.com/{REPOSITORY}/releases/download/{}/{asset_name}", release.tag_name);
    if asset.browser_download_url != expected { return None; }
    let url = Url::parse(&asset.browser_download_url).ok()?;
    let digest = asset.digest?.strip_prefix("sha256:")?.to_owned();
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) { return None; }
    Some(Release { version: version.to_string(), url, size: asset.size, digest: digest.to_ascii_lowercase() })
}

fn download_and_launch(release: &Release, engine: &Engine) -> Result<(), String> {
    let bytes = fetch(release.url.clone(), true, release.size, Duration::from_secs(90))
        .map_err(|error| format!("Could not download the update: {error}"))?;
    if bytes.len() != release.size || sha256(&bytes) != release.digest {
        return Err("The installer did not match the SHA-256 digest published by GitHub.".into());
    }
    let directory = tempfile::Builder::new().prefix("LanePivot-update-").tempdir().map_err(|error| error.to_string())?;
    let installer = directory.path().join(format!("LanePivot_{}_x64-setup.exe", release.version));
    let mut file = File::create_new(&installer).map_err(|error| error.to_string())?;
    file.write_all(&bytes).and_then(|()| file.sync_all()).map_err(|error| error.to_string())?;
    drop(file);
    drop(bytes);
    // Keep Windows' Internet zone marking when the temporary volume supports it.
    let mut zone = installer.as_os_str().to_os_string();
    zone.push(":Zone.Identifier");
    let _ = fs::write(zone, "[ZoneTransfer]\r\nZoneId=3\r\n");
    // Disallow replacement of the verified file while passing its path to Windows.
    let mut verified = OpenOptions::new().read(true).share_mode(1).open(&installer).map_err(|error| error.to_string())?;
    let mut actual = Vec::new();
    (&mut verified).take(release.size as u64 + 1).read_to_end(&mut actual).map_err(|error| error.to_string())?;
    if actual.len() != release.size || sha256(&actual) != release.digest {
        return Err("The downloaded installer changed before it could be opened.".into());
    }

    let _save = engine.save_lock.try_lock().map_err(|_| "Wait for the profile to finish saving, then try again.")?;
    stop_routing(engine)?;
    platform::start_installer(&installer).map_err(|error| format!("Could not open the verified installer: {error}"))?;
    drop(verified);
    let _ = directory.keep();
    Ok(())
}

pub(super) fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

fn stop_routing(engine: &Engine) -> Result<(), String> {
    {
        let mut inner = engine.state.lock().unwrap();
        match inner.runtime.state {
            Status::Stopped => return Ok(()),
            Status::Error => return Err("Quit and reopen LanePivot to clear the routing error before installing the update.".into()),
            Status::Starting => return Err("Wait for routing to finish starting before installing the update.".into()),
            Status::Stopping => {}
            Status::Running => inner.stop()?,
        }
    }

    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        match engine.state.lock().unwrap().runtime.state {
            Status::Stopped => return Ok(()),
            Status::Error => return Err("Routing reported an error while stopping. Check Activity before updating.".into()),
            _ => {}
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err("Routing did not finish stopping. No installer was launched.".into())
}

struct HttpHandle(*mut c_void);
impl HttpHandle {
    fn new(raw: *mut c_void) -> io::Result<Self> {
        if raw.is_null() { Err(io::Error::last_os_error()) } else { Ok(Self(raw)) }
    }
}
impl Drop for HttpHandle {
    fn drop(&mut self) { unsafe { WinHttpCloseHandle(self.0); } }
}

fn wide(text: &str) -> Vec<u16> { text.encode_utf16().chain([0]).collect() }

fn permitted_url(url: &Url, installer: bool) -> bool {
    if url.scheme() != "https" || url.port_or_known_default() != Some(443)
        || !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return false;
    }
    if installer {
        matches!(url.host_str(), Some("github.com" | "release-assets.githubusercontent.com" | "objects.githubusercontent.com"))
    } else {
        url.host_str() == Some("api.github.com") && url.path() == format!("/repos/{REPOSITORY}/releases/latest")
    }
}

fn fetch(mut url: Url, installer: bool, cap: usize, timeout: Duration) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let agent = wide(concat!("LanePivot/", env!("CARGO_PKG_VERSION")));
    let session = HttpHandle::new(unsafe { WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, null(), null(), 0) })?;
    if unsafe { WinHttpSetTimeouts(session.0, 2500, 3000, 3000, 3500) } == 0 { return Err(io::Error::last_os_error()); }
    for _ in 0..5 {
        if !permitted_url(&url, installer) { return Err(io::Error::other("Unexpected GitHub update destination")); }
        check_deadline(deadline)?;
        let host = wide(url.host_str().unwrap_or_default());
        let target = &url[url::Position::BeforePath..url::Position::AfterQuery];
        let target = wide(target);
        let connection = HttpHandle::new(unsafe { WinHttpConnect(session.0, host.as_ptr(), 443, 0) })?;
        let request = HttpHandle::new(unsafe {
            WinHttpOpenRequest(connection.0, null(), target.as_ptr(), null(), null(), null(), WINHTTP_FLAG_SECURE)
        })?;
        let redirect = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        if unsafe { WinHttpSetOption(request.0, WINHTTP_OPTION_REDIRECT_POLICY, (&redirect as *const u32).cast(), 4) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let headers = wide(if installer { "Accept: application/octet-stream\r\n" }
            else { "Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\n" });
        if unsafe { WinHttpSendRequest(request.0, headers.as_ptr(), u32::MAX, null(), 0, 0, 0) } == 0 ||
            unsafe { WinHttpReceiveResponse(request.0, null_mut()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut status = 0u32;
        let mut length = 4;
        if unsafe { WinHttpQueryHeaders(request.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, null(),
            (&mut status as *mut u32).cast(), &mut length, null_mut()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if installer && matches!(status, 301 | 302 | 303 | 307 | 308) {
            let mut location = vec![0u16; 8192];
            let mut length = (location.len() * 2) as u32;
            if unsafe { WinHttpQueryHeaders(request.0, WINHTTP_QUERY_LOCATION, null(), location.as_mut_ptr().cast(), &mut length, null_mut()) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let end = location.iter().position(|&word| word == 0).unwrap_or(location.len());
            url = url.join(&String::from_utf16_lossy(&location[..end])).map_err(io::Error::other)?;
            continue;
        }
        if status != 200 { return Err(io::Error::other(format!("GitHub returned HTTP {status}"))); }
        let mut bytes = Vec::new();
        let mut buffer = [0; 32768];
        loop {
            check_deadline(deadline)?;
            let mut read = 0u32;
            if unsafe { WinHttpReadData(request.0, buffer.as_mut_ptr().cast(), buffer.len() as u32, &mut read) } == 0 {
                return Err(io::Error::last_os_error());
            }
            if read == 0 { return Ok(bytes); }
            if bytes.len() + read as usize > cap { return Err(io::Error::other("GitHub update response was too large")); }
            bytes.extend_from_slice(&buffer[..read as usize]);
        }
    }
    Err(io::Error::other("Too many GitHub download redirects"))
}

fn check_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline { Err(io::Error::new(io::ErrorKind::TimedOut, "The GitHub request timed out")) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(tag: &str, host: &str, digest: serde_json::Value) -> Vec<u8> {
        let version = tag.trim_start_matches('v');
        let name = format!("LanePivot_{version}_x64-setup.exe");
        serde_json::to_vec(&serde_json::json!({
            "tag_name": tag, "prerelease": false, "draft": false,
            "assets": [{
                "name": name, "state": "uploaded", "size": 8700,
                "browser_download_url": format!("https://{host}/{REPOSITORY}/releases/download/{tag}/{name}"),
                "digest": digest
            }]
        })).unwrap()
    }

    #[test]
    fn dual_installer_release_selects_the_standard_update_only() {
        let current = Version::parse("0.5.4").unwrap();
        let digest = serde_json::json!(format!("sha256:{}", "a".repeat(64)));
        let mut data: serde_json::Value = serde_json::from_slice(&manifest("v0.6.0", "github.com", digest)).unwrap();
        let mut offline = data["assets"][0].clone();
        offline["name"] = "LanePivot_0.6.0_x64-offline-setup.exe".into();
        offline["size"] = 303_000_000.into();
        let assets = data["assets"].as_array_mut().unwrap();
        assets.insert(0, offline);
        let update = available_release(&serde_json::to_vec(&data).unwrap(), &current).unwrap();
        assert_eq!(update.version, "0.6.0");
        assert!(update.url.as_str().ends_with("/LanePivot_0.6.0_x64-setup.exe"));
        data["assets"].as_array_mut().unwrap().pop();
        assert!(available_release(&serde_json::to_vec(&data).unwrap(), &current).is_none());
    }

    #[test]
    fn only_a_newer_release_with_an_expected_installer_and_digest_is_offered() {
        let current = Version::parse("0.5.0").unwrap();
        let digest = serde_json::json!(format!("sha256:{}", "a".repeat(64)));
        assert!(available_release(&manifest("v0.5.1", "github.com", digest.clone()), &current).is_some());
        assert!(available_release(&manifest("v0.5.0", "github.com", digest.clone()), &current).is_none());
        assert!(available_release(&manifest("v0.6.0-beta.1", "github.com", digest.clone()), &current).is_none());
        assert!(available_release(&manifest("v0.5.1", "example.net", digest), &current).is_none());
        assert!(available_release(&manifest("v0.5.1", "github.com", serde_json::Value::Null), &current).is_none());
    }
}
