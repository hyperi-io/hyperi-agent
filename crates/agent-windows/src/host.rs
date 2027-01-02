// Project:   hyperi-agent
// File:      crates/agent-windows/src/host.rs
// Purpose:   The host's CPU, memory, volumes, interfaces and processes, from the Windows API
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The host's figures, from the Windows API.

// The module is the FFI to the kernel's figures, so unsafe code is its job.
#![allow(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::c_void;
use std::io;
use std::mem::{MaybeUninit, size_of};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Mutex, OnceLock, PoisonError, mpsc};
use std::time::{Duration, Instant, SystemTime};

use agent_core::host::{
    CpuMode, CpuTimes, Disk, DiskWork, Extras, HostReading, Interface, Mount, Space, Traffic, Used,
};
use agent_core::pass::Pass;
use windows_sys::Wdk::System::SystemInformation::{
    NtQuerySystemInformation, SystemTimeOfDayInformation,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, INVALID_HANDLE_VALUE, NO_ERROR, TRUE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_ROW2, MIB_IF_TABLE2,
};
use windows_sys::Win32::Storage::FileSystem::{
    BusTypeFileBackedVirtual, CreateFileW, DISK_SPACE_INFORMATION, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetDiskFreeSpaceExW,
    GetDriveTypeW, GetVolumeInformationW, GetVolumePathNamesForVolumeNameW, OPEN_EXISTING,
    QueryDosDeviceW,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    DISK_PERFORMANCE, IOCTL_DISK_PERFORMANCE, IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery,
    STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, StorageDeviceProperty,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::ProcessStatus::{
    ENUM_PAGE_FILE_INFORMATION, K32EnumPageFilesW, K32GetPerformanceInfo, PERFORMANCE_INFORMATION,
};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::SystemServices::FILE_READ_ONLY_VOLUME;
use windows_sys::Win32::System::Threading::GetActiveProcessorGroupCount;
use windows_sys::Win32::System::WindowsProgramming::{
    DRIVE_FIXED, SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION, SYSTEM_TIMEOFDAY_INFORMATION,
};
use windows_sys::core::{BOOL, HRESULT, PCWSTR};

use crate::links::wide_path;

/// 1970 in units of 100 ns since 1601, which Windows counts from.
pub(crate) const UNIX_EPOCH_1601: u64 = 116_444_736_000_000_000;

/// The class of `NtQuerySystemInformationEx` that gives each processor's times.
const PROCESSOR_TIMES: i32 = 8;

/// The most processors a group holds.
const GROUP_SIZE: usize = 64;

/// The bit of an interface row's flags for a filter, which repeats its adapter's counts.
const FILTER_INTERFACE: u8 = 1 << 1;

/// How long the disks, or the volumes, have to answer.
const DEVICE_LIMIT: Duration = Duration::from_secs(5);

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    /// `NtQuerySystemInformation` for one processor group, named by `input`.
    fn NtQuerySystemInformationEx(
        class: i32,
        input: *const c_void,
        input_bytes: u32,
        output: *mut c_void,
        output_bytes: u32,
        written: *mut u32,
    ) -> i32;
}

/// Reads everything but the filesystems.
pub fn read(extras: Extras) -> HostReading {
    let mut got = HostReading {
        booted: booted(),
        memory: memory(),
        interfaces: interfaces(),
        ..HostReading::default()
    };
    if let Some(info) = performance() {
        got.paging = paging(info.PageSize);
        got.processes = vec![(None, info.ProcessCount.into())];
    }
    if let Some(each) = processors() {
        let mut total = CpuTimes::default();
        for (mode, time) in each.iter().flat_map(CpuTimes::iter) {
            total.add(mode, time);
        }
        got.cpus = u32::try_from(each.len()).ok();
        got.cpu = Some(total);
        if extras.per_cpu {
            got.per_cpu = (0..).zip(each).collect();
        }
    }
    got
}

/// The work of each disk, and why each of the others gives none. A volume's own counts begin only
/// once a program has asked for its performance counters, and a disk's at boot.
pub fn read_disks() -> (Vec<Disk>, Vec<String>) {
    let names = match disk_names() {
        Ok(names) => names,
        Err(e) => return (Vec::new(), vec![format!("Windows lists no disks: {e}")]),
    };
    let (mut disks, mut lacks) = (Vec::new(), Vec::new());
    for (name, disk) in each(names, DEVICE_LIMIT, disk) {
        match disk {
            Some(Ok(disk)) => disks.push(disk),
            Some(Err(e)) => lacks.push(format!("{name} gives no counts: {e}")),
            None => {}
        }
    }
    (disks, lacks)
}

/// What `read` gives of each of `names`, in their order. One that doesn't answer within `limit`
/// gives None, is logged, and isn't asked again until it has.
fn each<T: Send + 'static>(
    names: Vec<String>,
    limit: Duration,
    read: fn(&str) -> T,
) -> Vec<(String, Option<T>)> {
    static OUT: Mutex<BTreeMap<String, Pass>> = Mutex::new(BTreeMap::new());
    let (tell, told) = mpsc::channel();
    let mut asked = BTreeSet::new();
    {
        let mut out = OUT.lock().unwrap_or_else(PoisonError::into_inner);
        out.retain(|_, pass| pass.running());
        for name in &names {
            if out.contains_key(name) {
                continue;
            }
            asked.insert(name.clone());
            let (tell, one) = (tell.clone(), name.clone());
            let pass = Pass::spawn("host-device", move || {
                let answer = read(&one);
                let _ = tell.send((one, answer));
            });
            out.insert(name.clone(), pass);
        }
    }
    drop(tell);
    let until = Instant::now() + limit;
    let mut answers = HashMap::new();
    while let Ok((name, answer)) =
        told.recv_timeout(until.saturating_duration_since(Instant::now()))
    {
        answers.insert(name, answer);
    }
    (names.into_iter())
        .map(|name| {
            let answer = answers.remove(&name);
            if answer.is_none() && asked.contains(&name) {
                tracing::warn!(device = %name, "left out of the host metrics until it answers");
            }
            (name, answer)
        })
        .collect()
}

/// Each disk's name, such as `PhysicalDrive0`.
fn disk_names() -> io::Result<Vec<String>> {
    let mut names = vec![0_u16; 1 << 14];
    loop {
        let room = u32::try_from(names.len()).unwrap_or(u32::MAX);
        // SAFETY: names has the characters given, and a null name asks for every device's.
        let used = unsafe { QueryDosDeviceW(ptr::null(), names.as_mut_ptr(), room) };
        if used != 0 {
            return Ok(disks_of(&names));
        }
        // It doesn't say how much room it needs, and a host with very many devices has 1 MB.
        let error = io::Error::last_os_error();
        let is_small = error.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER.cast_signed());
        if !is_small || names.len() >= 1 << 20 {
            return Err(error);
        }
        names.resize(names.len() * 4, 0);
    }
}

/// The disks among a list of NUL-terminated device names that an empty one ends, in order.
fn disks_of(names: &[u16]) -> Vec<String> {
    let number = |name: &str| name.strip_prefix("PhysicalDrive")?.parse::<u32>().ok();
    let mut found: Vec<(u32, String)> = names
        .split(|&c| c == 0)
        .take_while(|name| !name.is_empty())
        .filter_map(|name| {
            let name = String::from_utf16(name).ok()?;
            Some((number(&name)?, name))
        })
        .collect();
    found.sort_unstable();
    found.into_iter().map(|(_, name)| name).collect()
}

/// When the host started, as the kernel keeps it. The time now less the uptime is a little
/// different in each process, and a start that moves reads as a reset.
fn booted() -> Option<SystemTime> {
    let mut times = SYSTEM_TIMEOFDAY_INFORMATION::default();
    // SAFETY: times has the size given, which is what this class writes.
    let status = unsafe {
        NtQuerySystemInformation(
            SystemTimeOfDayInformation,
            (&raw mut times).cast(),
            u32::try_from(size_of_val(&times)).ok()?,
            ptr::null_mut(),
        )
    };
    // The boot comes first, in units of 100 ns since 1601.
    let boot = u64::from_le_bytes(*times.Reserved1.first_chunk()?);
    let since = boot.checked_sub(UNIX_EPOCH_1601).filter(|_| status >= 0)?;
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_nanos(since.checked_mul(100)?))
}

/// Each logical processor's times, group after group. None when any group can't be read, as a sum
/// of the rest isn't the host's.
fn processors() -> Option<Vec<CpuTimes>> {
    // SAFETY: the call takes no arguments and returns a number.
    let groups = unsafe { GetActiveProcessorGroupCount() };
    let mut all = Vec::new();
    for group in 0..groups {
        let mut times = [SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION::default(); GROUP_SIZE];
        let mut written = 0;
        // SAFETY: input is a local u16, which this class takes for its group, and times has the
        // bytes given.
        let status = unsafe {
            NtQuerySystemInformationEx(
                PROCESSOR_TIMES,
                (&raw const group).cast(),
                u32::try_from(size_of::<u16>()).ok()?,
                times.as_mut_ptr().cast(),
                u32::try_from(size_of_val(&times)).ok()?,
                &raw mut written,
            )
        };
        let count =
            usize::try_from(written).ok()? / size_of::<SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION>();
        if status < 0 || count == 0 {
            return None;
        }
        all.extend(times.iter().take(count).map(times_of));
    }
    (!all.is_empty()).then_some(all)
}

/// The kernel's time includes the idle, interrupt and deferred call times, so system is what is
/// left of it.
fn times_of(one: &SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION) -> CpuTimes {
    let [deferred, interrupt] = one.Reserved1;
    let interrupt = deferred.max(0).saturating_add(interrupt.max(0));
    let system = one.KernelTime - one.IdleTime;
    let mut times = CpuTimes::default();
    times.add(CpuMode::User, of_ticks(one.UserTime));
    times.add(CpuMode::System, of_ticks(system.saturating_sub(interrupt)));
    times.add(CpuMode::Idle, of_ticks(one.IdleTime));
    times.add(CpuMode::Interrupt, of_ticks(interrupt));
    times
}

/// A count of 100 ns, none for one below 0.
fn of_ticks(ticks: i64) -> Duration {
    let ticks = u64::try_from(ticks).unwrap_or_default();
    Duration::from_micros(ticks / 10)
}

fn memory() -> Option<Used> {
    let mut status = MEMORYSTATUSEX {
        dwLength: u32::try_from(size_of::<MEMORYSTATUSEX>()).ok()?,
        ..MEMORYSTATUSEX::default()
    };
    // SAFETY: status is a local whose length is set.
    let ok = unsafe { GlobalMemoryStatusEx(&raw mut status) };
    Used::of(status.ullTotalPhys, status.ullAvailPhys).filter(|_| ok != 0)
}

fn performance() -> Option<PERFORMANCE_INFORMATION> {
    let mut info = PERFORMANCE_INFORMATION::default();
    let bytes = u32::try_from(size_of::<PERFORMANCE_INFORMATION>()).ok()?;
    // SAFETY: info is a local of the bytes given.
    let ok = unsafe { K32GetPerformanceInfo(&raw mut info, bytes) };
    (ok != 0).then_some(info)
}

/// The pagefiles' own use, all of them together. None where there is none.
fn paging(page: usize) -> Option<Used> {
    unsafe extern "system" fn add(
        total: *mut c_void,
        file: *mut ENUM_PAGE_FILE_INFORMATION,
        _name: PCWSTR,
    ) -> BOOL {
        // SAFETY: total is the pair below, which outlives the call, and file is Windows's own.
        let (total, file) = unsafe { (&mut *total.cast::<(usize, usize)>(), &*file) };
        total.0 += file.TotalSize;
        total.1 += file.TotalInUse;
        TRUE
    }
    let mut pages: (usize, usize) = (0, 0);
    // SAFETY: pages is a local the callback alone writes while the call runs.
    let ok = unsafe { K32EnumPageFilesW(Some(add), (&raw mut pages).cast()) };
    let bytes = |pages: usize| u64::try_from(pages.saturating_mul(page)).ok();
    let (total, used) = (bytes(pages.0)?, bytes(pages.1)?);
    Used::of(total, total.saturating_sub(used)).filter(|_| ok != 0 && total > 0)
}

/// Each volume as `\\?\Volume{...}\`, which stays when its letter changes.
fn volumes() -> Vec<String> {
    let mut found = Vec::new();
    let mut name = [0_u16; 64];
    // SAFETY: name has the characters given.
    let search = unsafe { FindFirstVolumeW(name.as_mut_ptr(), 64) };
    if search == INVALID_HANDLE_VALUE {
        return found;
    }
    loop {
        found.push(text(&name));
        // SAFETY: search is open until it is closed below, and name has the characters given.
        if unsafe { FindNextVolumeW(search, name.as_mut_ptr(), 64) } == 0 {
            break;
        }
    }
    // SAFETY: search came from FindFirstVolumeW, and nothing uses it after this.
    unsafe {
        FindVolumeClose(search);
    }
    found
}

/// Where the volume called `guid` is mounted, its shortest path when it has several. None for one that isn't, such as the recovery
/// volume, and for one that isn't on a fixed disk.
fn path_of(guid: &str) -> Option<String> {
    let wide = wide_path(Path::new(guid));
    // SAFETY: wide is NUL-terminated.
    if unsafe { GetDriveTypeW(wide.as_ptr()) } != DRIVE_FIXED {
        return None;
    }
    let mut paths = vec![0_u16; 1024];
    // Once more with the room it says it needs, for a volume with very many folders.
    for _ in 0..2 {
        let mut length = 0;
        // SAFETY: wide is NUL-terminated, and paths has the characters given.
        let ok = unsafe {
            GetVolumePathNamesForVolumeNameW(
                wide.as_ptr(),
                paths.as_mut_ptr(),
                u32::try_from(paths.len()).ok()?,
                &raw mut length,
            )
        };
        if ok != 0 {
            return shortest(&paths);
        }
        paths.resize(usize::try_from(length).ok()?.max(paths.len()), 0);
    }
    None
}

/// The shortest of a list of NUL-terminated paths that an empty one ends.
fn shortest(paths: &[u16]) -> Option<String> {
    paths
        .split(|&c| c == 0)
        .take_while(|path| !path.is_empty())
        .min_by_key(|path| path.len())
        .map(String::from_utf16_lossy)
}

/// The characters before the first NUL.
fn text(chars: &[u16]) -> String {
    let end = chars.iter().position(|&c| c == 0).unwrap_or(chars.len());
    String::from_utf16_lossy(&chars[..end])
}

/// The work of the disk called `name` since the host started, or why Windows won't say.
fn disk(name: &str) -> io::Result<Disk> {
    let device: Vec<u16> = r"\\.\"
        .encode_utf16()
        .chain(name.encode_utf16())
        .chain([0])
        .collect();
    // SAFETY: device is NUL-terminated. No access is asked for, which is all the call below needs.
    let handle = unsafe {
        CreateFileW(
            device.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let mut counts = DISK_PERFORMANCE::default();
    // SAFETY: the call takes no input, and gives a DISK_PERFORMANCE.
    let counted = unsafe { control(handle, IOCTL_DISK_PERFORMANCE, None::<&()>, &mut counts) };
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        ..STORAGE_PROPERTY_QUERY::default()
    };
    let mut device = STORAGE_DEVICE_DESCRIPTOR::default();
    // SAFETY: the call takes a STORAGE_PROPERTY_QUERY, and gives what fits of the descriptor.
    let named = unsafe {
        control(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&query),
            &mut device,
        )
    };
    // SAFETY: handle came from CreateFileW, and nothing uses it after this.
    unsafe {
        CloseHandle(handle);
    }
    counted?;
    // A mounted disk image, whose work is its own disk's too.
    let layered = named.is_ok() && device.BusType == BusTypeFileBackedVirtual;
    disk_of(name, layered, &counts).ok_or_else(|| io::Error::other("it gave a count below 0"))
}

/// Asks the device `handle` is open on for `output`.
///
/// # Safety
///
/// `code` takes an `I`, or nothing where there is no `input`, and gives an `O`.
unsafe fn control<I, O>(
    handle: HANDLE,
    code: u32,
    input: Option<&I>,
    output: &mut O,
) -> io::Result<()> {
    let bytes = |size: usize| u32::try_from(size).unwrap_or_default();
    let mut written = 0;
    // SAFETY: handle is open, both sizes are of what is pointed to, and the caller vouches for
    // the types.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            code,
            input.map_or(ptr::null(), |input| ptr::from_ref(input).cast()),
            input.map_or(0, |input| bytes(size_of_val(input))),
            ptr::from_mut(output).cast(),
            bytes(size_of::<O>()),
            &raw mut written,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The disk's work, none when a count is below 0.
fn disk_of(name: &str, layered: bool, counts: &DISK_PERFORMANCE) -> Option<Disk> {
    let work = |bytes, operations: u32, time: i64| {
        Some(DiskWork {
            bytes: u64::try_from(bytes).ok()?,
            operations: Some(operations.into()),
            time: Some(Duration::from_micros(u64::try_from(time).ok()? / 10)),
        })
    };
    Some(Disk {
        name: name.to_owned(),
        layered,
        read: work(counts.BytesRead, counts.ReadCount, counts.ReadTime)?,
        written: work(counts.BytesWritten, counts.WriteCount, counts.WriteTime)?,
        // Windows counts the idle time, from no moment it names.
        busy: None,
    })
}

/// The mounted filesystems. One Windows can't read, such as one `BitLocker` has locked, has no
/// type and is left out.
pub fn mounts() -> Vec<Mount> {
    let found = each(volumes(), DEVICE_LIMIT, mount).into_iter();
    found.filter_map(|(_, mount)| mount.flatten()).collect()
}

fn mount(guid: &str) -> Option<Mount> {
    let path = path_of(guid)?;
    let wide = wide_path(Path::new(guid));
    let (mut flags, mut fs_type) = (0, [0_u16; 32]);
    // SAFETY: wide is NUL-terminated, fs_type has the characters given, and the call takes null
    // for what isn't asked.
    let ok = unsafe {
        GetVolumeInformationW(
            wide.as_ptr(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut flags,
            fs_type.as_mut_ptr(),
            32,
        )
    };
    (ok != 0).then(|| Mount {
        device: path.trim_end_matches('\\').to_owned(),
        path: PathBuf::from(guid),
        id: guid.to_owned(),
        mountpoint: path,
        fs_type: text(&fs_type),
        read_only: flags & FILE_READ_ONLY_VOLUME != 0,
    })
}

/// `GetDiskSpaceInformationW`, which gives a volume's room with no regard to quotas.
type RoomOf = unsafe extern "system" fn(PCWSTR, *mut DISK_SPACE_INFORMATION) -> HRESULT;

/// Windows has the call from Server 2019, so it is looked up as the agent runs and the agent
/// still starts on Server 2016.
fn room_of() -> Option<RoomOf> {
    static CALL: OnceLock<Option<RoomOf>> = OnceLock::new();
    *CALL.get_or_init(|| {
        // SAFETY: kernel32 is loaded in every process, the names are constants, and the export
        // has the signature fileapi.h declares for it.
        unsafe {
            let module = GetModuleHandleW(windows_sys::w!("kernel32.dll"));
            let call = GetProcAddress(module, c"GetDiskSpaceInformationW".as_ptr().cast())?;
            Some(std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                RoomOf,
            >(call))
        }
    })
}

/// The room on the volume at `path`, with no regard to quotas where Windows can say.
///
/// # Errors
///
/// Returns why the OS doesn't say.
pub fn space(path: &Path) -> io::Result<Space> {
    let wide = wide_path(path);
    let mut room = DISK_SPACE_INFORMATION::default();
    // SAFETY: wide is NUL-terminated, and room is a local the call fills.
    let asked = room_of().map(|room_of| unsafe { room_of(wide.as_ptr(), &raw mut room) });
    if asked.is_some_and(|result| result >= 0) {
        return Ok(of_room(&room));
    }
    // Server 2016 has no such call, and some ReFS volumes answer this one alone.
    let (mut total, mut free) = (0, 0);
    // SAFETY: wide is NUL-terminated, the call takes null for what isn't asked, and the rest
    // are locals it fills.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            ptr::null_mut(),
            &raw mut total,
            &raw mut free,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // This total has this account's quota taken in, and the free bytes don't.
    if free > total {
        return Err(io::Error::other("a quota hides the volume's size"));
    }
    Ok(Space::of_blocks(1, (total, free, free), (0, 0)))
}

/// What a storage pool has no room left to back is neither used nor free, so it is left out.
fn of_room(room: &DISK_SPACE_INFORMATION) -> Space {
    let free = room.ActualAvailableAllocationUnits;
    let size = u64::from(room.SectorsPerAllocationUnit) * u64::from(room.BytesPerSector);
    let missing = room.ActualPoolUnavailableAllocationUnits;
    let blocks = room.ActualTotalAllocationUnits.saturating_sub(missing);
    Space::of_blocks(size, (blocks, free, free), (0, 0))
}

/// Every interface but the loopback, whose name is in the host's language, and the filters over
/// them. Empty when the table can't be read.
fn interfaces() -> Vec<Interface> {
    let mut table: MaybeUninit<*mut MIB_IF_TABLE2> = MaybeUninit::uninit();
    // SAFETY: table is a local the call fills with a pointer to a table it allocates.
    let status = unsafe { GetIfTable2(table.as_mut_ptr()) };
    if status != NO_ERROR {
        return Vec::new();
    }
    // SAFETY: the call fills table whenever it succeeds.
    let table = unsafe { table.assume_init() };
    if table.is_null() {
        return Vec::new();
    }
    // SAFETY: on success table holds NumEntries consecutive rows, valid until FreeMibTable.
    let found = unsafe {
        // Not a reference to the declared array, which has one row and gives no access past it.
        let first = (&raw const (*table).Table).cast::<MIB_IF_ROW2>();
        std::slice::from_raw_parts(first, (*table).NumEntries as usize)
            .iter()
            .filter_map(interface)
            .collect()
    };
    // SAFETY: table came from GetIfTable2, and nothing reads it after this.
    unsafe {
        FreeMibTable(table.cast());
    }
    found
}

fn interface(row: &MIB_IF_ROW2) -> Option<Interface> {
    let is_filter = row.InterfaceAndOperStatusFlags._bitfield & FILTER_INTERFACE != 0;
    if is_filter || row.Type == IF_TYPE_SOFTWARE_LOOPBACK {
        return None;
    }
    Some(Interface {
        name: text(&row.Alias),
        received: Traffic {
            bytes: row.InOctets,
            packets: row.InUcastPkts.saturating_add(row.InNUcastPkts),
            errors: row.InErrors,
            dropped: Some(row.InDiscards),
        },
        transmitted: Traffic {
            bytes: row.OutOctets,
            packets: row.OutUcastPkts.saturating_add(row.OutNUcastPkts),
            errors: row.OutErrors,
            dropped: Some(row.OutDiscards),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_time_is_the_kernels_less_idle_and_interrupts() {
        let raw = |idle, kernel, user, deferred, interrupt| {
            let mut one = SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION::default();
            (one.IdleTime, one.KernelTime, one.UserTime) = (idle, kernel, user);
            one.Reserved1 = [deferred, interrupt];
            one
        };
        // Counts of 100 ns, and user, system, idle and interrupt in microseconds.
        let cases = [
            ((4000, 10_000, 2500, 300, 700), [250, 500, 400, 100]),
            // An idle count past the kernel's is a skew between two reads, never a wrap.
            ((9000, 8000, 10, 0, 0), [1, 0, 900, 0]),
        ];
        for ((idle, kernel, user, deferred, interrupt), want) in cases {
            let times = times_of(&raw(idle, kernel, user, deferred, interrupt));
            let modes = [
                CpuMode::User,
                CpuMode::System,
                CpuMode::Idle,
                CpuMode::Interrupt,
            ];
            let got = modes.map(|mode| times.get(mode).map(|time| time.as_micros()));
            assert_eq!(got, want.map(Some), "{idle} {kernel}");
        }
    }

    #[test]
    fn a_volume_goes_by_its_shortest_path() {
        let list = |paths: &str| paths.encode_utf16().collect::<Vec<u16>>();
        assert_eq!(
            shortest(&list("C:\\Data\\Logs\\\0E:\\\0\0junk")),
            Some("E:\\".to_owned())
        );
        assert_eq!(shortest(&list("\0")), None, "no letter and no folder");
    }

    #[test]
    fn a_filter_over_an_adapter_and_the_loopback_are_left_out() {
        let mut row = MIB_IF_ROW2::default();
        let name: Vec<u16> = "Ethernet".encode_utf16().collect();
        row.Alias[..name.len()].copy_from_slice(&name);
        (row.InOctets, row.InUcastPkts, row.InNUcastPkts) = (900, 5, 2);
        let got = interface(&row).expect("an adapter");
        assert_eq!((got.name.as_str(), got.received.packets), ("Ethernet", 7));
        row.InterfaceAndOperStatusFlags._bitfield = FILTER_INTERFACE | 1;
        assert_eq!(interface(&row), None);
        row.InterfaceAndOperStatusFlags._bitfield = 1;
        row.Type = IF_TYPE_SOFTWARE_LOOPBACK;
        assert_eq!(interface(&row), None);
    }

    #[test]
    fn a_disks_reads_and_writes_keep_their_own_counts() {
        let counts = DISK_PERFORMANCE {
            BytesRead: 1,
            BytesWritten: 2,
            ReadTime: 30_000,
            WriteTime: 40_000,
            ReadCount: 5,
            WriteCount: 6,
            ..DISK_PERFORMANCE::default()
        };
        let work = |bytes, operations, ms| DiskWork {
            bytes,
            operations: Some(operations),
            time: Some(Duration::from_millis(ms)),
        };
        let disk = disk_of("PhysicalDrive1", true, &counts).unwrap();
        assert_eq!((disk.read, disk.written), (work(1, 5, 3), work(2, 6, 4)));
        assert!(disk.layered);
    }

    /// Stuck until the test lets it go.
    static HELD: Mutex<()> = Mutex::new(());

    #[test]
    fn a_device_that_does_not_answer_costs_itself_alone() {
        fn read(name: &str) -> usize {
            if name == "stuck" {
                drop(HELD.lock());
            }
            name.len()
        }
        let ask = || {
            let names = ["quick", "stuck", "last"].map(str::to_owned).to_vec();
            each(names, Duration::from_millis(500), read)
        };
        let want = |stuck| {
            [("quick", Some(5)), ("stuck", stuck), ("last", Some(4))]
                .map(|(name, answer)| (name.to_owned(), answer))
        };
        let held = HELD.lock().unwrap();
        assert_eq!(ask(), want(None));
        assert_eq!(ask(), want(None), "and holds one thread");
        drop(held);
        let until = Instant::now() + Duration::from_secs(10);
        while ask() != want(Some(5)) {
            assert!(Instant::now() < until, "asked again once it answers");
        }
    }

    #[test]
    fn what_a_pool_cannot_back_is_not_used() {
        let room = DISK_SPACE_INFORMATION {
            ActualTotalAllocationUnits: 100,
            ActualAvailableAllocationUnits: 30,
            ActualPoolUnavailableAllocationUnits: 10,
            SectorsPerAllocationUnit: 8,
            BytesPerSector: 512,
            ..DISK_SPACE_INFORMATION::default()
        };
        let space = of_room(&room);
        assert_eq!((space.used, space.free), (60 * 4096, 30 * 4096));
    }

    #[test]
    fn disks_are_told_from_every_other_device_and_go_by_number() {
        let devices = "C:\0PhysicalDrive10\0PhysicalDrive2\0PhysicalDrive\0PhysicalDriveX\0NUL\0\0PhysicalDrive7\0";
        let devices: Vec<u16> = devices.encode_utf16().collect();
        assert_eq!(disks_of(&devices), ["PhysicalDrive2", "PhysicalDrive10"]);
    }

    /// Readings from this host, held to what must be true anywhere.
    #[test]
    fn this_host_reads() {
        let got = read(Extras {
            per_cpu: true,
            pressure: false,
        });
        let idle = got.cpu.as_ref().and_then(|cpu| cpu.get(CpuMode::Idle));
        assert!(idle.is_some_and(|idle| idle > Duration::ZERO));
        // SAFETY: the call takes a constant and returns a number.
        let active =
            unsafe { windows_sys::Win32::System::Threading::GetActiveProcessorCount(u16::MAX) };
        assert_eq!(got.cpus, Some(active));
        assert_eq!(got.per_cpu.len(), active as usize);
        let booted = got.booted.expect("a boot");
        assert_eq!(super::booted(), Some(booted), "it never moves");
        // SAFETY: the call takes no arguments and returns a number.
        let up = unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() };
        let up_by_boot = booted.elapsed().expect("a boot in the past");
        assert!(up_by_boot.abs_diff(Duration::from_millis(up)) < Duration::from_mins(5));
        assert!(got.memory.is_some_and(|m| m.used > 0 && m.free > 0));
        assert!(got.processes[0].1 > 10, "{:?}", got.processes);
        assert_ne!(got.interfaces, []);
        let is_system = |name: &str| name.eq_ignore_ascii_case("C:");
        let (disks, lacks) = read_disks();
        assert!(
            disks
                .iter()
                .any(|disk| disk.read.bytes > 0 && !disk.layered),
            "{disks:?}: {lacks:?}"
        );

        let mounts = mounts();
        let system = mounts.iter().find(|mount| is_system(&mount.device));
        let system = system.expect("a system volume");
        assert_eq!(system.fs_type, "NTFS");
        assert!(space(&system.path).expect("the volume's room").used > 0);
        assert!(space(Path::new("Q:\\no\\such")).is_err());
    }
}
