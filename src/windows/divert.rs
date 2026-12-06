use std::{ffi::{c_void, CString}, io, os::windows::ffi::OsStrExt, path::Path, ptr};

type Handle = isize;
type Open = unsafe extern "system" fn(*const i8, u32, i16, u64) -> Handle;
type Recv = unsafe extern "system" fn(Handle, *mut u8, u32, *mut u32, *mut Address) -> i32;
type Send = unsafe extern "system" fn(Handle, *const u8, u32, *mut u32, *const Address) -> i32;
type Close = unsafe extern "system" fn(Handle) -> i32;
type Checksums = unsafe extern "system" fn(*mut u8, u32, *mut Address, u64) -> i32;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryExW(filename: *const u16, reserved: Handle, flags: u32) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
    fn FreeLibrary(module: Handle) -> i32;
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
    fn drop(&mut self) { unsafe { FreeLibrary(self.0); } }
}

pub struct Divert {
    handle: Handle,
    recv: Recv,
    send: Send,
    close: Close,
    checksums: Checksums,
    _library: Library,
}

impl Divert {
    pub fn open(path: &Path, filter: &str) -> io::Result<Self> {
        let absolute = path.canonicalize()?;
        let wide: Vec<_> = absolute.as_os_str().encode_wide().chain([0]).collect();
        let module = unsafe { LoadLibraryExW(wide.as_ptr(), 0, 0x1100) };
        if module == 0 { return Err(io::Error::last_os_error()); }
        let lib = Library(module);
        macro_rules! function {
            ($name:literal, $kind:ty) => {{
                let address = unsafe { GetProcAddress(lib.0, concat!($name, "\0").as_ptr()) };
                if address.is_null() {
                    return Err(io::Error::last_os_error());
                }
                unsafe { std::mem::transmute::<*const c_void, $kind>(address) }
            }};
        }
        let open = function!("WinDivertOpen", Open);
        let recv = function!("WinDivertRecv", Recv);
        let send = function!("WinDivertSend", Send);
        let close = function!("WinDivertClose", Close);
        let checksums = function!("WinDivertHelperCalcChecksums", Checksums);
        let filter = CString::new(filter)?;
        let handle = unsafe { open(filter.as_ptr().cast(), 0, 0, 0) };
        if handle == -1 { return Err(io::Error::last_os_error()); }
        Ok(Self { handle, recv, send, close, checksums, _library: lib })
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
    fn drop(&mut self) { unsafe { (self.close)(self.handle); } }
}
