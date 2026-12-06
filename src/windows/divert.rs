use std::{ffi::{c_void, CString}, io, os::windows::ffi::OsStrExt, path::Path, ptr, sync::{Arc, Mutex, Weak, atomic::{AtomicBool, Ordering}}};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, FWP_E_IN_USE};

type Handle = isize;
type Open = unsafe extern "system" fn(*const i8, u32, i16, u64) -> Handle;
type Recv = unsafe extern "system" fn(Handle, *mut u8, u32, *mut u32, *mut Address) -> i32;
type Send = unsafe extern "system" fn(Handle, *const u8, u32, *mut u32, *const Address) -> i32;
type Close = unsafe extern "system" fn(Handle) -> i32;
type Shutdown = unsafe extern "system" fn(Handle, u32) -> i32;
type GetParam = unsafe extern "system" fn(Handle, u32, *mut u64) -> i32;
type Checksums = unsafe extern "system" fn(*mut u8, u32, *mut Address, u64) -> i32;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryExW(filename: *const u16, reserved: Handle, flags: u32) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
    fn FreeLibrary(module: Handle) -> i32;
    fn CancelIoEx(handle: Handle, overlapped: *const c_void) -> i32;
}

#[derive(Clone, Copy, Default)]
#[repr(C, align(8))]
pub struct Address {
    timestamp: i64,
    bits: u32,
    reserved: u32,
    network: [u32; 16],
}

const _: [(); 80] = [(); std::mem::size_of::<Address>()];

impl Address {
    pub fn outbound(self) -> bool { self.bits & (1 << 17) != 0 }

    pub fn inbound(mut self, ipv6: bool) -> Self {
        // Retain the original interface indices. Clear direction, loopback and checksum flags.
        self.bits = if ipv6 { 1 << 20 } else { 0 };
        self
    }
}

struct Library(Handle);

impl Drop for Library {
    fn drop(&mut self) {
        if self.0 != 0 { unsafe { FreeLibrary(self.0); } }
    }
}

pub struct Divert {
    handle: Handle,
    recv: Recv,
    send: Send,
    close: Close,
    shutdown: Shutdown,
    get_param: GetParam,
    checksums: Checksums,
    _library: Library,
}

impl Divert {
    pub fn open(path: &Path, filter: &str) -> io::Result<Self> {
        Self::open_with_flags(path, filter, 0, 0)
    }

    fn open_with_flags(path: &Path, filter: &str, priority: i16, flags: u64) -> io::Result<Self> {
        let absolute = path.canonicalize().map_err(|error| api_error("Resolve WinDivert DLL path", error))?;
        let wide: Vec<_> = absolute.as_os_str().encode_wide().chain([0]).collect();
        let module = unsafe { LoadLibraryExW(wide.as_ptr(), 0, 0x1100) };
        if module == 0 { return Err(api_error("LoadLibraryExW", io::Error::last_os_error())); }
        let lib = Library(module);
        macro_rules! function {
            ($name:literal, $kind:ty) => {{
                let address = unsafe { GetProcAddress(lib.0, concat!($name, "\0").as_ptr()) };
                if address.is_null() {
                    return Err(api_error(concat!("GetProcAddress ", $name), io::Error::last_os_error()));
                }
                unsafe { std::mem::transmute::<*const c_void, $kind>(address) }
            }};
        }
        let open = function!("WinDivertOpen", Open);
        let recv = function!("WinDivertRecv", Recv);
        let send = function!("WinDivertSend", Send);
        let close = function!("WinDivertClose", Close);
        let shutdown = function!("WinDivertShutdown", Shutdown);
        let get_param = function!("WinDivertGetParam", GetParam);
        let checksums = function!("WinDivertHelperCalcChecksums", Checksums);
        let filter = CString::new(filter)?;
        let handle = unsafe { open(filter.as_ptr().cast(), 0, priority, flags) };
        if handle == -1 { return Err(open_error(path, io::Error::last_os_error())); }
        Ok(Self { handle, recv, send, close, shutdown, get_param, checksums, _library: lib })
    }

    pub fn version(&self) -> Option<(u64, u64)> {
        let (mut major, mut minor) = (0, 0);
        let ok = unsafe { (self.get_param)(self.handle, 3, &mut major) != 0 && (self.get_param)(self.handle, 4, &mut minor) != 0 };
        ok.then_some((major, minor))
    }

    fn shutdown_receive(&self) -> io::Result<()> {
        if unsafe { (self.shutdown)(self.handle, 1) } != 0 { return Ok(()); }
        let error = io::Error::last_os_error();
        unsafe { CancelIoEx(self.handle, ptr::null()); }
        Err(api_error("WinDivertShutdown(RECV)", error))
    }

    pub fn close(mut self) -> io::Result<()> {
        let handle = std::mem::replace(&mut self.handle, -1);
        if unsafe { (self.close)(handle) } == 0 {
            return Err(api_error("WinDivertClose", io::Error::last_os_error()));
        }
        Ok(())
    }

    pub fn recv(&self, buffer: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut size = 0;
        let mut address = Address::default();
        if unsafe { (self.recv)(self.handle, buffer.as_mut_ptr(), buffer.len() as u32, &mut size, &mut address) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((size as usize, address))
    }

    pub fn send(&self, buffer: &mut [u8], mut address: Address, modified: bool) -> io::Result<()> {
        if modified {
            unsafe { (self.checksums)(buffer.as_mut_ptr(), buffer.len() as u32, &mut address, 0); }
        }
        if unsafe { (self.send)(self.handle, buffer.as_ptr(), buffer.len() as u32, ptr::null_mut(), &address) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for Divert {
    fn drop(&mut self) {
        if self.handle != -1 { unsafe { (self.close)(self.handle); } }
    }
}

#[derive(Default)]
pub(crate) struct CaptureStop {
    requested: AtomicBool,
    state: Mutex<(Weak<Divert>, Option<io::Error>)>,
}

impl CaptureStop {
    pub fn requested(&self) -> bool { self.requested.load(Ordering::Acquire) }

    pub(super) fn shutdown_failed(&self) -> bool {
        self.requested() && self.state.lock().unwrap().1.is_some()
    }

    pub fn request(&self) {
        let mut state = self.state.lock().unwrap();
        if !self.requested.swap(true, Ordering::AcqRel) {
            if let Some(divert) = state.0.upgrade() {
                state.1 = divert.shutdown_receive().err();
            }
        }
    }

    pub(super) fn attach(&self, divert: &Arc<Divert>) {
        let mut state = self.state.lock().unwrap();
        state.0 = Arc::downgrade(divert);
        if self.requested() { state.1 = divert.shutdown_receive().err(); }
    }

    pub(super) fn detach(&self) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        state.0 = Weak::new();
        state.1.take().map_or(Ok(()), Err)
    }
}

pub(super) fn api_error(api: &str, error: io::Error) -> io::Error {
    io::Error::other(format!("{api}: {}", error_details(&error)))
}

fn error_details(error: &io::Error) -> String {
    match error.raw_os_error() {
        Some(code) => format!("{error} [0x{:08X}]", code as u32),
        None => error.to_string(),
    }
}

fn open_error(path: &Path, error: io::Error) -> io::Error {
    let description = match error.raw_os_error() {
        Some(FWP_E_IN_USE) => format!("{} {}", error_details(&error), super::services::conflict_message()),
        Some(code) if code == ERROR_ACCESS_DENIED as i32 => format!(
            "{}. Approve Administrator access when starting routing, or use an Administrator terminal for the CLI.", error_details(&error)
        ),
        _ => error_details(&error),
    };
    io::Error::other(format!("WinDivertOpen at {}: {description}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::UdpSocket, sync::{Condvar, mpsc}, thread, time::Duration};
    use windows_sys::Win32::Foundation::{SetLastError, ERROR_NO_DATA};

    #[test]
    fn reports_a_win_divert_conflict_as_distinct_from_access_denied() {
        let dll = Path::new("WinDivert.dll");
        let conflict = open_error(dll, io::Error::from_raw_os_error(FWP_E_IN_USE)).to_string();
        assert!(conflict.contains("FWP_E_IN_USE, 0x8032000A"));
        assert!(!conflict.contains("Administrator terminal"));

        let denied = open_error(dll, io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32)).to_string();
        assert!(denied.contains("Approve Administrator access"));
    }

    #[derive(Default)]
    struct MockDriver {
        state: Mutex<(bool, bool, usize, usize)>,
        changed: Condvar,
    }

    unsafe extern "system" fn mock_recv(handle: Handle, _: *mut u8, _: u32, _: *mut u32, _: *mut Address) -> i32 {
        let driver = unsafe { &*(handle as *const MockDriver) };
        let mut state = driver.state.lock().unwrap();
        state.0 = true;
        driver.changed.notify_all();
        drop(driver.changed.wait_while(state, |state| !state.1).unwrap());
        unsafe { SetLastError(ERROR_NO_DATA); }
        0
    }

    unsafe extern "system" fn mock_shutdown(handle: Handle, _: u32) -> i32 {
        let driver = unsafe { &*(handle as *const MockDriver) };
        let mut state = driver.state.lock().unwrap();
        state.1 = true;
        state.2 += 1;
        driver.changed.notify_all();
        1
    }

    unsafe extern "system" fn mock_close(handle: Handle) -> i32 {
        unsafe { &*(handle as *const MockDriver) }.state.lock().unwrap().3 += 1;
        1
    }

    unsafe extern "system" fn mock_send(_: Handle, _: *const u8, _: u32, _: *mut u32, _: *const Address) -> i32 { 1 }
    unsafe extern "system" fn mock_checksums(_: *mut u8, _: u32, _: *mut Address, _: u64) -> i32 { 1 }
    unsafe extern "system" fn mock_get_param(_: Handle, _: u32, _: *mut u64) -> i32 { 0 }

    #[test]
    fn stop_interrupts_waiting_receive_and_closes_once_over_100_sessions() {
        for _ in 0..100 {
            let driver = Box::<MockDriver>::default();
            let divert = Arc::new(Divert { handle: (&*driver as *const MockDriver) as isize,
                shutdown: mock_shutdown, close: mock_close, recv: mock_recv, send: mock_send,
                checksums: mock_checksums, get_param: mock_get_param, _library: Library(0) });
            let stop = CaptureStop::default();
            stop.attach(&divert);
            let receiver = Arc::clone(&divert);
            let receiving = thread::spawn(move || receiver.recv(&mut [0; 128]));
            let state = driver.state.lock().unwrap();
            let (state, wait) = driver.changed.wait_timeout_while(state, Duration::from_secs(2), |state| !state.0).unwrap();
            drop(state);
            stop.request();
            stop.request();
            let result = receiving.join().unwrap();
            assert!(!wait.timed_out());
            assert_eq!(result.err().unwrap().raw_os_error(), Some(ERROR_NO_DATA as i32));
            stop.detach().unwrap();
            Arc::try_unwrap(divert).ok().unwrap().close().unwrap();
            let state = driver.state.lock().unwrap();
            assert_eq!((state.2, state.3), (1, 1));
        }
    }

    #[test]
    #[ignore = "requires Administrator and an already loaded WinDivert driver; sniffs synthetic loopback traffic only"]
    fn native_win_divert_reopens_with_idle_and_loopback_udp_receivers() {
        let dll = std::env::var_os("LANEPIVOT_TEST_WINDIVERT_DLL").expect("Set LANEPIVOT_TEST_WINDIVERT_DLL");
        let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = listener.local_addr().unwrap();
        let source = sender.local_addr().unwrap();
        let filter = format!("outbound and loopback and ip and udp and udp.SrcPort == {} and udp.DstPort == {}", source.port(), target.port());
        for cycle in 0..100 {
            // SNIFF | RECV_ONLY | NO_INSTALL. The test never changes the driver service or intercepts unrelated traffic.
            let divert = Arc::new(Divert::open_with_flags(Path::new(&dll), &filter, 1999, 1 | 4 | 16).unwrap());
            let stop = CaptureStop::default();
            stop.attach(&divert);
            let receiver = Arc::clone(&divert);
            let (received, status) = mpsc::channel();
            let thread = thread::spawn(move || {
                let mut packet = [0; 256];
                loop {
                    match receiver.recv(&mut packet) {
                        Ok(_) => { let _ = received.send(()); }
                        Err(error) => return error.raw_os_error(),
                    }
                }
            });
            if cycle % 2 == 0 {
                sender.send_to(b"LanePivot shutdown test", target).unwrap();
                let packet = status.recv_timeout(Duration::from_secs(2));
                stop.request();
                assert!(packet.is_ok(), "loopback packet did not reach WinDivert in cycle {cycle}");
            } else {
                thread::sleep(Duration::from_millis(10));
                stop.request();
            }
            assert_eq!(thread.join().unwrap(), Some(ERROR_NO_DATA as i32));
            stop.detach().unwrap();
            Arc::try_unwrap(divert).ok().unwrap().close().unwrap();
        }
    }
}
