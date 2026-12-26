// Project:   hyperi-agent
// File:      crates/agent-windows/src/priority.rs
// Purpose:   Runs the service at low priority under a CPU cap
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Runs the service at below-normal CPU priority, with background I/O and a hard CPU cap.
//!
//! A log agent must not slow the host it watches. The cursors and the pipeline's backpressure
//! mean a capped agent loses nothing, it catches up slower.
//!
//! The cap is a job object with a hard rate limit, the documented way to cap one process's CPU.
//! Background mode (`PROCESS_MODE_BACKGROUND_BEGIN`) is what lowers I/O priority. It also drops
//! the CPU class to idle-like and the memory priority to the lowest, so the class is set to
//! below normal after it and the memory priority is put back to normal.

#![allow(unsafe_code)]

use std::fmt;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
    JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0, JobObjectCpuRateControlInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{
    BELOW_NORMAL_PRIORITY_CLASS, GetCurrentProcess, MEMORY_PRIORITY_INFORMATION,
    MEMORY_PRIORITY_NORMAL, PROCESS_MODE_BACKGROUND_BEGIN, ProcessMemoryPriority, SetPriorityClass,
    SetProcessInformation,
};

/// What `apply` managed. A step that failed is `false` and its error is in `errors`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    /// The process is in the below-normal CPU class.
    pub below_normal: bool,
    /// The process asked for background (low) I/O priority.
    pub low_io: bool,
    /// The percent of total CPU the job caps the process at, `None` when no cap is set.
    pub cpu_cap_percent: Option<u8>,
    /// One line for each step that failed.
    pub errors: Vec<String>,
}

impl fmt::Display for Applied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "priority {}, io {}, cpu cap {}",
            if self.below_normal {
                "below_normal"
            } else {
                "normal"
            },
            if self.low_io { "low" } else { "normal" },
            self.cpu_cap_percent
                .map_or_else(|| "off".to_owned(), |p| format!("{p}%")),
        )
    }
}

/// The job's `CpuRate`: hundredths of a percent of all cores.
#[must_use]
pub fn cpu_rate(percent: u8) -> u32 {
    // A percentage over 100 is clamped. The config rejects one before it gets here.
    u32::from(percent.min(100)) * 100
}

/// The job handle, kept open so the cap lasts as long as the process.
static JOB: OnceLock<OwnedHandle> = OnceLock::new();

/// Lowers this process's priority and caps its CPU at `cpu_cap_percent` of the host's total.
///
/// 0 sets no cap. A step that fails is reported in the result and the others still run, because
/// a service that can't be capped should still start.
pub fn apply(cpu_cap_percent: u8) -> Applied {
    let mut errors = Vec::new();
    let mut note = |what: &str| errors.push(format!("{what}: {}", io::Error::last_os_error()));

    // SAFETY: the pseudo handle for this process is always valid and needs no closing.
    let me = unsafe { GetCurrentProcess() };
    // SAFETY: a call on this process with a documented flag.
    let low_io = unsafe { SetPriorityClass(me, PROCESS_MODE_BACKGROUND_BEGIN) } != 0;
    if !low_io {
        note("lowering I/O priority");
    }
    // Background mode also drops memory priority to the lowest, which gets the agent's pages
    // trimmed before everything else's. Put it back, and keep the low I/O priority.
    let memory = MEMORY_PRIORITY_INFORMATION {
        MemoryPriority: MEMORY_PRIORITY_NORMAL,
    };
    // SAFETY: ProcessMemoryPriority takes a MEMORY_PRIORITY_INFORMATION of the size given.
    let memory_restored = low_io
        && unsafe {
            SetProcessInformation(
                me,
                ProcessMemoryPriority,
                std::ptr::from_ref(&memory).cast(),
                u32::try_from(size_of::<MEMORY_PRIORITY_INFORMATION>()).unwrap_or(0),
            )
        } != 0;
    if low_io && !memory_restored {
        note("restoring memory priority");
    }
    // SAFETY: as above.
    let below_normal = unsafe { SetPriorityClass(me, BELOW_NORMAL_PRIORITY_CLASS) } != 0;
    if !below_normal {
        note("setting below-normal priority");
    }

    let cap = (cpu_cap_percent > 0).then(|| match cap_cpu(me, cpu_cap_percent) {
        Ok(()) => Some(cpu_cap_percent),
        Err(e) => {
            errors.push(format!("capping CPU: {e}"));
            None
        }
    });
    Applied {
        below_normal,
        low_io,
        cpu_cap_percent: cap.flatten(),
        errors,
    }
}

fn cap_cpu(process: HANDLE, percent: u8) -> io::Result<()> {
    // SAFETY: an unnamed job with default security.
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateJobObjectW returned a new handle that nothing else owns.
    let job = unsafe { OwnedHandle::from_raw_handle(job) };
    let info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
        ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
        Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 {
            CpuRate: cpu_rate(percent),
        },
    };
    // SAFETY: info is the struct this information class takes, and the size passed is its own.
    let set = unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectCpuRateControlInformation,
            std::ptr::from_ref(&info).cast(),
            u32::try_from(size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>()).unwrap_or(0),
        )
    };
    if set == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both handles are open.
    if unsafe { AssignProcessToJobObject(job.as_raw_handle(), process) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _ = JOB.set(job);
    Ok(())
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::System::JobObjects::QueryInformationJobObject;
    use windows_sys::Win32::System::Threading::{GetPriorityClass, GetProcessInformation};

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryInformationProcess(
            process: HANDLE,
            class: u32,
            info: *mut std::ffi::c_void,
            len: u32,
            returned: *mut u32,
        ) -> i32;
    }

    use super::*;

    #[test]
    fn the_rate_is_hundredths_of_a_percent() {
        for (percent, rate) in [(0, 0), (1, 100), (25, 2500), (100, 10_000), (255, 10_000)] {
            assert_eq!(cpu_rate(percent), rate, "{percent}%");
        }
    }

    /// Lowers the test process itself, which nothing else in the run minds.
    #[test]
    fn apply_sets_the_class_and_the_job_rate() {
        let applied = apply(25);
        assert!(applied.errors.is_empty(), "{:?}", applied.errors);
        assert_eq!(
            applied.to_string(),
            "priority below_normal, io low, cpu cap 25%"
        );

        // SAFETY: queries this process's own class.
        let class = unsafe { GetPriorityClass(GetCurrentProcess()) };
        assert_eq!(class, BELOW_NORMAL_PRIORITY_CLASS);

        // SAFETY: ProcessIoPriority (33) writes one u32 into the buffer given.
        let io = unsafe {
            let mut value = u32::MAX;
            let status = NtQueryInformationProcess(
                GetCurrentProcess(),
                33,
                std::ptr::from_mut(&mut value).cast(),
                4,
                std::ptr::null_mut(),
            );
            assert_eq!(status, 0, "NtQueryInformationProcess {status:#x}");
            value
        };
        let mut memory = MEMORY_PRIORITY_INFORMATION::default();
        // SAFETY: ProcessMemoryPriority fills a MEMORY_PRIORITY_INFORMATION of the size given.
        let ok = unsafe {
            GetProcessInformation(
                GetCurrentProcess(),
                ProcessMemoryPriority,
                std::ptr::from_mut(&mut memory).cast(),
                4,
            )
        };
        assert_ne!(ok, 0, "{}", io::Error::last_os_error());
        // IoPriorityVeryLow, which background mode sets.
        assert_eq!(io, 0);
        assert_eq!(memory.MemoryPriority, MEMORY_PRIORITY_NORMAL);

        let job = JOB.get().expect("the job was kept").as_raw_handle();
        let mut info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION::default();
        // SAFETY: info is the struct this class returns and the size is its own.
        let ok = unsafe {
            QueryInformationJobObject(
                job,
                JobObjectCpuRateControlInformation,
                std::ptr::from_mut(&mut info).cast(),
                u32::try_from(size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>()).unwrap(),
                std::ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0, "{}", io::Error::last_os_error());
        assert_eq!(
            info.ControlFlags,
            JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP
        );
        // SAFETY: the rate was written as the CpuRate arm.
        assert_eq!(unsafe { info.Anonymous.CpuRate }, 2500);
    }
}
