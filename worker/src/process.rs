#[cfg(windows)]
mod platform {
    use std::ffi::c_void;
    use std::mem::size_of;

    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    impl FileTime {
        fn ticks(self) -> u64 {
            (u64::from(self.high) << 32) | u64::from(self.low)
        }
    }

    #[repr(C)]
    #[derive(Default)]
    struct MemoryCounters {
        size: u32,
        page_faults: u32,
        peak_working_set: usize,
        working_set: usize,
        quota_peak_paged_pool: usize,
        quota_paged_pool: usize,
        quota_peak_non_paged_pool: usize,
        quota_non_paged_pool: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn GetProcessTimes(
            process: *mut c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn K32GetProcessMemoryInfo(
            process: *mut c_void,
            counters: *mut MemoryCounters,
            size: u32,
        ) -> i32;
        fn Sleep(milliseconds: u32);
        fn QueryPerformanceCounter(value: *mut i64) -> i32;
    }

    pub fn cpu_seconds() -> Option<f64> {
        let (mut creation, mut exit, mut kernel, mut user) = Default::default();
        // The pseudo-handle is valid for the current process and the output records are writable.
        let success = unsafe {
            GetProcessTimes(
                GetCurrentProcess(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        };
        (success != 0).then(|| (kernel.ticks() + user.ticks()) as f64 / 10_000_000.0)
    }

    pub fn peak_working_set() -> Option<usize> {
        let size = size_of::<MemoryCounters>() as u32;
        let mut counters = MemoryCounters {
            size,
            ..Default::default()
        };
        // The Windows API writes only the supplied structure, whose size is passed explicitly.
        let success = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, size) };
        (success != 0).then_some(counters.peak_working_set)
    }

    pub fn qpc() -> i64 {
        let mut value = 0;
        unsafe {
            QueryPerformanceCounter(&mut value);
        }
        value
    }

    pub fn pacing_sleep() {
        // Match the one-millisecond scheduler sleep used by the .NET replay.
        unsafe { Sleep(1) };
    }
}

#[cfg(not(windows))]
mod platform {
    pub fn cpu_seconds() -> Option<f64> {
        None
    }

    pub fn peak_working_set() -> Option<usize> {
        None
    }

    pub fn pacing_sleep() {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

pub use platform::{cpu_seconds, pacing_sleep, peak_working_set, qpc};
