use std::{
    ffi::{c_void, OsStr},
    fs::File,
    io,
    net::{Ipv4Addr, Ipv6Addr},
    os::windows::{ffi::OsStrExt, io::{AsRawHandle, FromRawHandle}},
    path::Path,
    ptr::{null, null_mut},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH},
    Foundation::{HWND, LPARAM, LRESULT, WPARAM, WAIT_OBJECT_0},
    Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6},
    System::{
        Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE},
        Threading::{GetProcessId, WaitForSingleObject},
    },
    UI::{
        Controls::Dialogs::{CommDlgExtendedError, GetOpenFileNameW, OPENFILENAMEW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST},
        Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass, ShellExecuteExW, ShellExecuteW, SHELLEXECUTEINFOW, SEE_MASK_NOCLOSEPROCESS},
        WindowsAndMessaging::{IsIconic, SetForegroundWindow, ShowWindow, SW_HIDE, SW_RESTORE, SW_SHOW, SW_SHOWNORMAL, WM_CLOSE, WM_NCDESTROY},
    },
};

#[link(name = "kernel32")]
extern "system" {
    fn CreateNamedPipeW(name: *const u16, access: u32, mode: u32, instances: u32, output_size: u32, input_size: u32, timeout: u32, security: isize) -> isize;
    fn ConnectNamedPipe(pipe: isize, overlapped: isize) -> i32;
    fn DisconnectNamedPipe(pipe: isize) -> i32;
    fn GetNamedPipeClientProcessId(pipe: isize, pid: *mut u32) -> i32;
    fn SetNamedPipeHandleState(pipe: isize, mode: *const u32, collection: isize, timeout: isize) -> i32;
}

#[derive(serde::Serialize)]
pub struct Adapter {
    pub name: String,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain([0]).collect()
}

pub fn adapters() -> io::Result<Vec<Adapter>> {
    let mut size = 15 * 1024u32;
    for _ in 0..3 {
        // Aligned storage for the API's linked structures.
        let mut storage = vec![0u64; (size as usize).div_ceil(8)];
        let first = storage.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let status = unsafe { GetAdaptersAddresses(AF_UNSPEC.into(), 0x0e, null_mut(), first, &mut size) };
        if status == 111 { continue; }
        if status == 232 { return Ok(Vec::new()); }
        if status != 0 { return Err(io::Error::from_raw_os_error(status as i32)); }

        let mut result = Vec::new();
        let mut adapter = first;
        while let Some(entry) = unsafe { adapter.as_ref() } {
            if entry.OperStatus == 1 && entry.IfType != 24 && !entry.FriendlyName.is_null() {
                let mut end = 0;
                while unsafe { *entry.FriendlyName.add(end) } != 0 { end += 1; }
                let name = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(entry.FriendlyName, end) });
                let mut ipv4 = Vec::new();
                let mut ipv6 = Vec::new();
                let mut address = entry.FirstUnicastAddress;
                while let Some(unicast) = unsafe { address.as_ref() } {
                    if let Some(raw) = unsafe { unicast.Address.lpSockaddr.as_ref() } {
                        if raw.sa_family == AF_INET {
                            let socket = unsafe { &*unicast.Address.lpSockaddr.cast::<SOCKADDR_IN>() };
                            let ip = unsafe { socket.sin_addr.S_un.S_addr };
                            ipv4.push(Ipv4Addr::from(ip.to_ne_bytes()).to_string());
                        } else if raw.sa_family == AF_INET6 {
                            let socket = unsafe { &*unicast.Address.lpSockaddr.cast::<SOCKADDR_IN6>() };
                            let ip = Ipv6Addr::from(unsafe { socket.sin6_addr.u.Byte });
                            if !ip.is_unicast_link_local() { ipv6.push(ip.to_string()); }
                        }
                    }
                    address = unicast.Next;
                }
                if !ipv4.is_empty() || !ipv6.is_empty() { result.push(Adapter { name, ipv4, ipv6 }); }
            }
            adapter = entry.Next;
        }
        result.sort_by(|left, right| left.name.cmp(&right.name));
        return Ok(result);
    }
    Err(io::Error::other("The network adapters changed while being queried"))
}

// Quote a Windows argument using the CRT command line quoting rules.
fn quote(argument: &str) -> String {
    let mut output = String::from("\"");
    let mut slashes = 0;
    for character in argument.chars() {
        if character == '\\' {
            slashes += 1;
            continue;
        }
        let count = if character == '"' { slashes * 2 + 1 } else { slashes };
        output.extend(std::iter::repeat_n('\\', count));
        slashes = 0;
        output.push(character);
    }
    output.extend(std::iter::repeat_n('\\', slashes * 2));
    output.push('"');
    output
}

pub fn start_worker(path: &Path, args: &[String]) -> io::Result<File> {
    launch_elevated(path, args, SW_HIDE)
}

pub fn start_installer(path: &Path) -> io::Result<File> {
    launch_elevated(path, &["/UPDATE".into()], SW_SHOWNORMAL)
}

pub fn open_diagnostic_file(path: &Path) -> io::Result<()> {
    let target = wide(path);
    let verb = wide("open");
    let result = unsafe { ShellExecuteW(null_mut(), verb.as_ptr(), target.as_ptr(), null(), null(), SW_SHOWNORMAL) };
    if result as isize > 32 { Ok(()) } else { Err(io::Error::other(format!("Windows could not open the diagnostic log (ShellExecuteW {:#x}).", result as isize))) }
}

fn launch_elevated(path: &Path, args: &[String], show: i32) -> io::Result<File> {
    let filename = wide(path);
    let parameters = wide(args.iter().map(|arg| quote(arg)).collect::<Vec<_>>().join(" "));
    let verb = wide("runas");
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb = verb.as_ptr();
    info.lpFile = filename.as_ptr();
    info.lpParameters = parameters.as_ptr();
    info.lpDirectory = null();
    info.nShow = show;
    let com = unsafe { CoInitializeEx(null::<c_void>(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32) };
    let result = if unsafe { ShellExecuteExW(&mut info) } != 0 && !info.hProcess.is_null() {
        Ok(unsafe { File::from_raw_handle(info.hProcess) })
    } else {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(1223) {
            Err(io::Error::other("Administrator approval was cancelled."))
        } else { Err(error) }
    };
    if com >= 0 { unsafe { CoUninitialize(); } }
    result
}

pub fn worker_exited(process: &File, timeout_ms: u32) -> bool {
    unsafe { WaitForSingleObject(process.as_raw_handle(), timeout_ms) == WAIT_OBJECT_0 }
}

pub fn worker_id(process: &File) -> u32 {
    unsafe { GetProcessId(process.as_raw_handle()) }
}

pub fn pick_executable(owner: isize) -> io::Result<Option<String>> {
    let mut buffer = vec![0u16; 32768];
    let filter = wide("Applications (*.exe)\0*.exe\0");
    let mut options = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: owner as HWND,
        lpstrFilter: filter.as_ptr(),
        lpstrFile: buffer.as_mut_ptr(),
        nMaxFile: buffer.len() as u32,
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        ..Default::default()
    };
    if unsafe { GetOpenFileNameW(&mut options) } == 0 {
        let error = unsafe { CommDlgExtendedError() };
        return if error == 0 { Ok(None) } else { Err(io::Error::other(format!("Windows file picker error 0x{error:x}"))) };
    }
    let length = buffer.iter().position(|&word| word == 0).unwrap_or(buffer.len());
    Ok(Some(String::from_utf16_lossy(&buffer[..length])))
}

const TRAY_SUBCLASS: usize = 1;

pub fn install_close_to_tray(hwnd: isize) -> io::Result<()> {
    if unsafe { SetWindowSubclass(hwnd as HWND, Some(close_to_tray), TRAY_SUBCLASS, 0) } == 0 {
        return Err(io::Error::other("Could not register the close-to-tray handler."));
    }
    Ok(())
}

pub fn restore_tray_window(hwnd: isize) {
    let hwnd = hwnd as HWND;
    // Read the HWND state because the toolkit can have a stale visibility flag.
    unsafe {
        let show = if IsIconic(hwnd) != 0 { SW_RESTORE } else { SW_SHOW };
        ShowWindow(hwnd, show as i32);
        SetForegroundWindow(hwnd);
    }
}

unsafe extern "system" fn close_to_tray(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM, id: usize, _: usize) -> LRESULT {
    if message == WM_CLOSE {
        ShowWindow(hwnd, SW_HIDE as i32);
        return 0;
    }
    if message == WM_NCDESTROY {
        RemoveWindowSubclass(hwnd, Some(close_to_tray), id);
    }
    DefSubclassProc(hwnd, message, wparam, lparam)
}

#[cfg(test)]
#[test]
fn native_minimize_keeps_a_visible_taskbar_window_and_close_hides_it() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, IsWindowVisible, SendMessageW, SC_MINIMIZE,
        SW_SHOWNOACTIVATE, WM_SYSCOMMAND, WS_OVERLAPPEDWINDOW,
    };

    let class = wide("STATIC");
    let hwnd = unsafe {
        CreateWindowExW(0, class.as_ptr(), null(), WS_OVERLAPPEDWINDOW,
            -30000, -30000, 320, 200, null_mut(), null_mut(), null_mut(), null())
    };
    assert!(!hwnd.is_null(), "{}", io::Error::last_os_error());
    struct Window(HWND);
    impl Drop for Window {
        fn drop(&mut self) { unsafe { DestroyWindow(self.0); } }
    }
    let window = Window(hwnd);
    install_close_to_tray(window.0 as isize).unwrap();
    unsafe {
        ShowWindow(window.0, SW_SHOWNOACTIVATE as i32);
        SendMessageW(window.0, WM_SYSCOMMAND, SC_MINIMIZE as usize, 0);
        assert_ne!(IsIconic(window.0), 0);
        assert_ne!(IsWindowVisible(window.0), 0);
        SendMessageW(window.0, WM_CLOSE, 0, 0);
        assert_eq!(IsWindowVisible(window.0), 0);
    }
}

pub struct Server {
    pub log: File,
    pub control: File,
}

impl Server {
    pub fn create() -> io::Result<(Self, String)> {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|error| io::Error::other(error.to_string()))?;
        let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let name = format!(r"\\.\pipe\LanePivot-{suffix}");
        // Separate synchronous handles avoid a blocking log read holding up Stop.
        // Changing the server handle to blocking mode requires write attributes.
        let log = make_pipe(&format!("{name}-log"), 3)?; // PIPE_ACCESS_DUPLEX
        let control = make_pipe(&format!("{name}-control"), 2)?;
        Ok((Self { log, control }, name))
    }

    pub fn connect(&self, process: &File) -> io::Result<()> {
        let expected = unsafe { GetProcessId(process.as_raw_handle()) };
        if expected == 0 { return Err(io::Error::last_os_error()); }
        connect_pipe(&self.log, process, expected)?;
        connect_pipe(&self.control, process, expected)
    }
}

fn make_pipe(name: &str, direction: u32) -> io::Result<File> {
    let name = wide(name);
    // First instance only, reject remote clients, nonblocking connect.
    let handle = unsafe { CreateNamedPipeW(name.as_ptr(), 0x80000 | direction, 0x09, 1, 1024, 65536, 0, 0) };
    if handle == -1 { return Err(io::Error::last_os_error()); }
    Ok(unsafe { File::from_raw_handle(handle as _) })
}

fn connect_pipe(pipe: &File, process: &File, expected: u32) -> io::Result<()> {
        let handle = pipe.as_raw_handle() as isize;
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            if unsafe { ConnectNamedPipe(handle, 0) } == 0 {
                let error = io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(535 | 536) => {}
                    Some(232) => { unsafe { DisconnectNamedPipe(handle); } }
                    _ => return Err(error),
                }
            }
            let mut pid = 0;
            if unsafe { GetNamedPipeClientProcessId(handle, &mut pid) } != 0 {
                if pid == expected {
                    if unsafe { SetNamedPipeHandleState(handle, &0, 0, 0) } == 0 {
                        return Err(io::Error::last_os_error());
                    }
                    return Ok(());
                }
                unsafe { DisconnectNamedPipe(handle); }
            }
            if unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } == 0 {
                return Err(io::Error::other("The engine exited before opening its control pipe."));
            }
            thread::sleep(Duration::from_millis(25));
        }
        Err(io::Error::other("The engine did not open its control pipe in time."))
}
