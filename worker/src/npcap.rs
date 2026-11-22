use crate::pcap::{Frame, Link};
use std::ffi::{CStr, CString, c_char, c_void};
use std::io;
use std::path::PathBuf;
use std::ptr::{self, NonNull};
use std::slice;

type Handle = *mut c_void;
type Open = unsafe extern "C" fn(*const c_char, i32, i32, i32, *mut c_char) -> Handle;
type Close = unsafe extern "C" fn(Handle);
type Datalink = unsafe extern "C" fn(Handle) -> i32;
type Next = unsafe extern "C" fn(Handle, *mut *const PacketHeader, *mut *const u8) -> i32;
type Error = unsafe extern "C" fn(Handle) -> *const c_char;
type Stats = unsafe extern "C" fn(Handle, *mut StatsRecord) -> i32;

#[repr(C)]
struct PacketHeader {
    seconds: i32,
    micros: i32,
    captured: u32,
    original: u32,
}

#[repr(C)]
#[derive(Default)]
struct StatsRecord {
    received: u32,
    dropped: u32,
    interface_dropped: u32,
    captured: u32,
    sent: u32,
    network_dropped: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
    fn GetProcAddress(module: Handle, name: *const c_char) -> *mut c_void;
    fn FreeLibrary(module: Handle) -> i32;
}

struct Module(NonNull<c_void>);

impl Module {
    fn system_npcap() -> io::Result<Self> {
        use std::os::windows::ffi::OsStrExt;
        let mut system_path = [0u16; 1024];
        let length =
            unsafe { GetSystemDirectoryW(system_path.as_mut_ptr(), system_path.len() as u32) }
                as usize;
        if length == 0 || length >= system_path.len() {
            return Err(io::Error::last_os_error());
        }
        let mut path = PathBuf::from(String::from_utf16_lossy(&system_path[..length]));
        path.push("Npcap");
        path.push("wpcap.dll");
        let wide = path
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect::<Vec<_>>();
        // Resolve dependencies only beside Npcap or in System32.
        let loaded = unsafe { LoadLibraryExW(wide.as_ptr(), ptr::null_mut(), 0x100 | 0x800) };
        NonNull::new(loaded)
            .map(Self)
            .ok_or_else(io::Error::last_os_error)
    }

    fn resolve(&self, name: &CStr) -> io::Result<NonNull<c_void>> {
        let address = unsafe { GetProcAddress(self.0.as_ptr(), name.as_ptr()) };
        NonNull::new(address).ok_or_else(io::Error::last_os_error)
    }
}

impl Drop for Module {
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.0.as_ptr());
        }
    }
}

pub struct LiveCapture {
    handle: NonNull<c_void>,
    close: Close,
    next: Next,
    error: Error,
    stats: Stats,
    pub link: Link,
    _module: Module,
}

impl LiveCapture {
    pub fn open(device: &str) -> io::Result<Self> {
        let library = Module::system_npcap()?;
        // Each symbol is resolved from the Npcap DLL with its published Windows ABI.
        let open: Open =
            unsafe { std::mem::transmute(library.resolve(c"pcap_open_live")?.as_ptr()) };
        let close: Close = unsafe { std::mem::transmute(library.resolve(c"pcap_close")?.as_ptr()) };
        let next: Next = unsafe { std::mem::transmute(library.resolve(c"pcap_next_ex")?.as_ptr()) };
        let datalink: Datalink =
            unsafe { std::mem::transmute(library.resolve(c"pcap_datalink")?.as_ptr()) };
        let error: Error =
            unsafe { std::mem::transmute(library.resolve(c"pcap_geterr")?.as_ptr()) };
        let stats: Stats = unsafe { std::mem::transmute(library.resolve(c"pcap_stats")?.as_ptr()) };
        let device = CString::new(device)?;
        let mut err = [0 as c_char; 256];
        let handle = unsafe { open(device.as_ptr(), 262_144, 1, 20, err.as_mut_ptr()) };
        let handle = NonNull::new(handle).ok_or_else(|| {
            io::Error::other(
                unsafe { CStr::from_ptr(err.as_ptr()) }
                    .to_string_lossy()
                    .into_owned(),
            )
        })?;
        let wire_link = unsafe { datalink(handle.as_ptr()) };
        let link = match wire_link {
            0 => Link::Null,
            1 => Link::Ethernet,
            12 | 101 => Link::Raw,
            228 => Link::Ipv4,
            229 => Link::Ipv6,
            _ => {
                unsafe {
                    close(handle.as_ptr());
                }
                return Err(io::Error::other(format!(
                    "Unsupported Npcap link type {wire_link}"
                )));
            }
        };
        Ok(Self {
            handle,
            close,
            next,
            error,
            stats,
            link,
            _module: library,
        })
    }

    pub fn next_frame(&mut self) -> io::Result<Option<Frame<'_>>> {
        let mut header = ptr::null();
        let mut data = ptr::null();
        let status = unsafe { (self.next)(self.handle.as_ptr(), &mut header, &mut data) };
        match status {
            0 => Ok(None),
            1 if !header.is_null() && !data.is_null() => {
                let header = unsafe { &*header };
                if header.captured > 262_144
                    || header.captured > header.original
                    || !(0..1_000_000).contains(&header.micros)
                {
                    return Err(io::Error::other("Invalid Npcap packet header"));
                }
                // The borrowed frame cannot outlive this mutable borrow of the capture.
                Ok(Some(Frame {
                    ticks: i64::from(header.seconds) * 10_000_000 + i64::from(header.micros) * 10,
                    bytes: unsafe { slice::from_raw_parts(data, header.captured as usize) },
                }))
            }
            _ => {
                let error = unsafe { (self.error)(self.handle.as_ptr()) };
                let message = if error.is_null() {
                    format!("Npcap read failed ({status})")
                } else {
                    unsafe { CStr::from_ptr(error) }
                        .to_string_lossy()
                        .into_owned()
                };
                Err(io::Error::other(message))
            }
        }
    }

    pub fn delivered_drops(&self) -> Option<u32> {
        let mut record = StatsRecord::default();
        let status = unsafe { (self.stats)(self.handle.as_ptr(), &mut record) };
        (status == 0).then_some(record.dropped)
    }
}

impl Drop for LiveCapture {
    fn drop(&mut self) {
        unsafe {
            (self.close)(self.handle.as_ptr());
        }
    }
}
