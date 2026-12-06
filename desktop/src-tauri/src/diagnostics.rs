use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};
use windows_sys::Win32::Foundation::SYSTEMTIME;

const MAX_BYTES: u64 = 256 * 1024;

#[link(name = "kernel32")]
extern "system" {
    fn GetSystemTime(time: *mut SYSTEMTIME);
}

pub(crate) struct Diagnostics(PathBuf);

impl Diagnostics {
    pub fn new(path: PathBuf) -> Self { Self(path) }

    pub fn path(&self) -> &Path { &self.0 }

    pub fn record(&self, line: &str) -> io::Result<()> {
        if let Some(parent) = self.0.parent() { fs::create_dir_all(parent)?; }
        if self.0.metadata().is_ok_and(|file| file.len() >= MAX_BYTES) {
            let previous = self.0.with_extension("previous.log");
            fs::rename(&self.0, previous)?;
        }
        let mut time = SYSTEMTIME::default();
        unsafe { GetSystemTime(&mut time); }
        let entry = format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z {}\n",
            time.wYear, time.wMonth, time.wDay, time.wHour, time.wMinute, time.wSecond, time.wMilliseconds,
            line.replace(['\n', '\r'], " "));
        OpenOptions::new().create(true).append(true).open(&self.0)?.write_all(entry.as_bytes())
    }
}

// Persist lifecycle diagnostics only. Connection activity stays in the GUI.
pub(crate) fn is_worker_diagnostic(line: &str) -> bool {
    let line = line.strip_prefix("Error: ").unwrap_or(line);
    ["WinDivert", "Resolve WinDivert", "LoadLibraryExW", "GetProcAddress WinDivert",
        "A relay still holds a WinDivert reference", "Windows metrics "]
        .iter().any(|prefix| line.starts_with(prefix))
}
