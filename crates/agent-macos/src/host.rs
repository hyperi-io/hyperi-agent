// Project:   hyperi-agent
// File:      crates/agent-macos/src/host.rs
// Purpose:   The host's CPU, memory, disks, interfaces and mounts, from the kernel and IOKit
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The host's figures, from the Mach host, `sysctl` and `IOKit`.

use std::ffi::{CStr, c_char};
use std::mem::{MaybeUninit, size_of};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, SystemTime};

use agent_core::host::{
    CpuMode, CpuTimes, Disk, DiskWork, Extras, HostReading, Interface, Mount, Space, Traffic, Used,
};
use objc2_core_foundation::{CFDictionary, CFNumber, CFRetained, CFString, CFType};
use objc2_io_kit::{
    IOIteratorNext, IOObjectRelease, IORegistryEntryCreateCFProperty,
    IORegistryEntrySearchCFProperty, IOServiceGetMatchingServices, IOServiceMatching, io_object_t,
    kIOMainPortDefault, kIORegistryIterateParents, kIORegistryIterateRecursively, kIOServicePlane,
};

/// The kernel's order of its tick counters. A fourth, for nice, is always 0.
const MODES: [CpuMode; 3] = [CpuMode::User, CpuMode::System, CpuMode::Idle];

/// Reads everything but the filesystems.
pub fn read(extras: Extras) -> HostReading {
    let (cpu, cpu_from) = cpu_times().unzip();
    HostReading {
        booted: booted(),
        cpu,
        cpu_from,
        cpus: by_name::<u32>(c"hw.logicalcpu"),
        load: load(),
        memory: memory(),
        paging: paging(),
        interfaces: interfaces()
            .into_iter()
            .filter_map(|(index, name)| interface(index, name))
            .collect(),
        processes: process_count()
            .map(|count| (None, count))
            .into_iter()
            .collect(),
        left_out: [
            (
                extras.per_cpu,
                "metrics.host.per_cpu isn't read on macOS, so its CPU time is the total",
            ),
            (
                extras.pressure,
                "macOS has no pressure figures, which metrics.host.pressure asks for",
            ),
        ]
        .into_iter()
        .filter_map(|(asked, why)| asked.then_some(why))
        .collect(),
        ..HostReading::default()
    }
}

/// The CPU ticks counted since the first read. The kernel's own counts are 32 bits, which wrap in
/// weeks on a many-core Mac with nothing to say how often they have.
#[derive(Debug, Clone)]
struct Counted {
    from: SystemTime,
    last: [u32; 3],
    total: [u64; 3],
}

impl Counted {
    const fn start(ticks: [u32; 3], now: SystemTime) -> Self {
        Self {
            from: now,
            last: ticks,
            total: [0; 3],
        }
    }

    /// Adds the ticks since the last read, across one wrap at most, and gives the totals as modes.
    fn advance(&mut self, ticks: [u32; 3], per_second: u64) -> CpuTimes {
        let mut times = CpuTimes::default();
        let counters = self.total.iter_mut().zip(self.last).zip(ticks);
        for (mode, ((total, last), now)) in MODES.into_iter().zip(counters) {
            *total += u64::from(now.wrapping_sub(last));
            times.add(mode, Duration::from_millis(*total * 1000 / per_second));
        }
        self.last = ticks;
        times
    }
}

/// CPU time over every CPU since the first read, and when that was. None when the call fails.
fn cpu_times() -> Option<(CpuTimes, SystemTime)> {
    static COUNTED: Mutex<Option<Counted>> = Mutex::new(None);
    let ticks = load_ticks()?;
    #[allow(unsafe_code)]
    // SAFETY: the call takes a constant and returns a number.
    let per_second = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let per_second = u64::try_from(per_second).ok().filter(|&n| n > 0)?;
    let mut held = COUNTED.lock().unwrap_or_else(PoisonError::into_inner);
    let counted = held.get_or_insert_with(|| Counted::start(ticks, SystemTime::now()));
    let got = (counted.advance(ticks, per_second), counted.from);
    drop(held);
    Some(got)
}

/// This process's name for the Mach host, which is the same for its life, so one send right is
/// taken and kept.
fn host_port() -> mach2::port::mach_port_t {
    static PORT: OnceLock<mach2::port::mach_port_t> = OnceLock::new();
    *PORT.get_or_init(|| {
        #[allow(unsafe_code)]
        // SAFETY: the call takes no arguments and returns a port name.
        unsafe {
            mach2::mach_init::mach_host_self()
        }
    })
}

/// The user, system and idle ticks, summed over the CPUs.
fn load_ticks() -> Option<[u32; 3]> {
    let mut info = libc::host_cpu_load_info { cpu_ticks: [0; 4] };
    let mut count = libc::HOST_CPU_LOAD_INFO_COUNT;
    #[allow(unsafe_code)]
    // SAFETY: info is a local host_cpu_load_info of the HOST_CPU_LOAD_INFO_COUNT integers the
    // flavor fills, and count is the room for them.
    let status = unsafe {
        libc::host_statistics(
            host_port(),
            libc::HOST_CPU_LOAD_INFO,
            (&raw mut info).cast(),
            &raw mut count,
        )
    };
    let [user, system, idle, _] = info.cpu_ticks;
    (status == 0).then_some([user, system, idle])
}

/// A type every bit pattern is a valid value of, so the kernel can fill one.
trait Plain: Copy {}
impl Plain for u32 {}
impl Plain for u64 {}
impl Plain for libc::timeval {}
impl Plain for libc::xsw_usage {}

/// The kernel's value called `name`. None when it has none of that size.
fn by_name<T: Plain>(name: &CStr) -> Option<T> {
    let mut value = MaybeUninit::<T>::zeroed();
    let mut len = size_of::<T>();
    #[allow(unsafe_code)]
    // SAFETY: name is NUL-terminated, value has len bytes, and no new value is set.
    let status = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            value.as_mut_ptr().cast(),
            &raw mut len,
            ptr::null_mut(),
            0,
        )
    };
    #[allow(unsafe_code)]
    // SAFETY: a T is any bytes, and these were zeroed and then filled.
    (status == 0 && len == size_of::<T>()).then(|| unsafe { value.assume_init() })
}

fn booted() -> Option<SystemTime> {
    let at: libc::timeval = by_name(c"kern.boottime")?;
    let since = Duration::from_secs(u64::try_from(at.tv_sec).ok()?);
    SystemTime::UNIX_EPOCH.checked_add(since)
}

fn load() -> Option<[f64; 3]> {
    let mut averages = [0.0; 3];
    #[allow(unsafe_code)]
    // SAFETY: averages has room for the three asked for.
    let given = unsafe { libc::getloadavg(averages.as_mut_ptr(), 3) };
    (given == 3).then_some(averages)
}

/// Memory as Activity Monitor has it used: an app's own, wired and compressed. A cached file is
/// dropped when a program asks for room, so it's available.
fn memory() -> Option<Used> {
    let total: u64 = by_name(c"hw.memsize")?;
    let page: u32 = by_name(c"vm.pagesize")?;
    let mut held = MaybeUninit::<libc::vm_statistics64>::zeroed();
    let mut count = libc::HOST_VM_INFO64_COUNT;
    #[allow(unsafe_code)]
    // SAFETY: held is a local vm_statistics64 of the HOST_VM_INFO64_COUNT integers the flavor
    // fills, and count is the room for them.
    let status = unsafe {
        libc::host_statistics64(
            host_port(),
            libc::HOST_VM_INFO64,
            held.as_mut_ptr().cast(),
            &raw mut count,
        )
    };
    if status != 0 {
        return None;
    }
    #[allow(unsafe_code)]
    // SAFETY: the struct is plain integers, zeroed and then filled.
    let held = unsafe { held.assume_init() };
    let (internal, purgeable) = (held.internal_page_count, held.purgeable_count);
    let (wired, compressed) = (held.wire_count, held.compressor_page_count);
    let app = u64::from(internal.saturating_sub(purgeable));
    let used = (app + u64::from(wired) + u64::from(compressed)) * u64::from(page);
    Used::of(total, total.saturating_sub(used))
}

/// The swap files' use. macOS makes them as it needs them, so a Mac that never swapped has none.
fn paging() -> Option<Used> {
    let swap: libc::xsw_usage = by_name(c"vm.swapusage")?;
    let (total, free) = (swap.xsu_total, swap.xsu_avail);
    Used::of(total, free).filter(|_| total > 0)
}

fn process_count() -> Option<u64> {
    #[allow(unsafe_code)]
    // SAFETY: with no buffer the call writes nothing and returns how many there may be.
    let room = unsafe { libc::proc_listallpids(ptr::null_mut(), 0) };
    let mut ids: Vec<libc::pid_t> = vec![0; usize::try_from(room).ok()? + 1024];
    let bytes = libc::c_int::try_from(ids.len() * size_of::<libc::pid_t>()).ok()?;
    #[allow(unsafe_code)]
    // SAFETY: ids has that many bytes.
    let count = unsafe { libc::proc_listallpids(ids.as_mut_ptr().cast(), bytes) };
    // A full list may be a part of it.
    let count = usize::try_from(count)
        .ok()
        .filter(|n| (1..ids.len()).contains(n))?;
    u64::try_from(count).ok()
}

/// A handle to a registry object, released when it goes.
struct Entry(io_object_t);

impl Drop for Entry {
    fn drop(&mut self) {
        IOObjectRelease(self.0);
    }
}

/// Each block storage driver's work, under the name of the disk it drives.
pub fn disks() -> Vec<Disk> {
    #[allow(unsafe_code)]
    // SAFETY: the name is NUL-terminated.
    let wanted = unsafe { IOServiceMatching(c"IOBlockStorageDriver".as_ptr()) };
    let Some(wanted) = wanted else {
        return Vec::new();
    };
    let mut found: io_object_t = 0;
    #[allow(unsafe_code)]
    // SAFETY: a mutable dictionary is a dictionary, and found is a local the call fills with an
    // iterator this owns.
    let status = unsafe {
        let wanted: CFRetained<CFDictionary> = CFRetained::cast_unchecked(wanted);
        IOServiceGetMatchingServices(kIOMainPortDefault, Some(wanted), &raw mut found)
    };
    if status != 0 {
        return Vec::new();
    }
    let drivers = Entry(found);
    let next = || Some(IOIteratorNext(drivers.0)).filter(|&driver| driver != 0);
    std::iter::from_fn(next)
        .filter_map(|driver| disk(&Entry(driver)))
        .collect()
}

/// A property list's dictionary, with strings for keys and objects for values.
type Properties = CFRetained<CFDictionary<CFString, CFType>>;

fn properties(value: CFRetained<CFType>) -> Option<Properties> {
    let value = value.downcast::<CFDictionary>().ok()?;
    #[allow(unsafe_code)]
    // SAFETY: the registry's dictionaries are property lists.
    Some(unsafe { CFRetained::cast_unchecked(value) })
}

/// The property called `key` of the nearest entry `along` the service plane that has it.
fn search(driver: &Entry, key: &'static str, along: u32) -> Option<CFRetained<CFType>> {
    let mut plane: [c_char; 128] = [0; 128];
    for (to, from) in plane.iter_mut().zip(kIOServicePlane.to_bytes()) {
        *to = from.cast_signed();
    }
    #[allow(unsafe_code)]
    // SAFETY: the driver is a live entry and plane a NUL-terminated name.
    unsafe {
        IORegistryEntrySearchCFProperty(
            driver.0,
            &raw mut plane,
            Some(&CFString::from_static_str(key)),
            None,
            kIORegistryIterateRecursively | along,
        )
    }
}

/// The disk a driver drives. None for a card reader with no card, whose driver has no disk.
fn disk(driver: &Entry) -> Option<Disk> {
    // The first named entry below a driver is its whole disk, and partitions are below that.
    let name = search(driver, "BSD Name", 0)?;
    let device = search(
        driver,
        "Protocol Characteristics",
        kIORegistryIterateParents,
    );
    // A mounted disk image, whose file is on another disk.
    let is_image = device.and_then(properties).is_some_and(|device| {
        let link = device.get(&CFString::from_static_str("Physical Interconnect"));
        let link = link.and_then(|link| link.downcast::<CFString>().ok());
        link.is_some_and(|link| link.to_string() == "Virtual Interface")
    });
    #[allow(unsafe_code)]
    // SAFETY: the driver is a live entry.
    let counts = unsafe {
        let key = CFString::from_static_str("Statistics");
        IORegistryEntryCreateCFProperty(driver.0, Some(&key), None, 0)
    };
    let counts = properties(counts?)?;
    let count = |key: &'static str| {
        let value = counts.get(&CFString::from_static_str(key))?;
        u64::try_from(value.downcast::<CFNumber>().ok()?.as_i64()?).ok()
    };
    let work = |bytes, operations, time| {
        Some(DiskWork {
            bytes: count(bytes)?,
            operations: count(operations),
            time: count(time).map(Duration::from_nanos),
        })
    };
    Some(Disk {
        name: name.downcast::<CFString>().ok()?.to_string(),
        layered: is_image,
        read: work("Bytes (Read)", "Operations (Read)", "Total Time (Read)")?,
        written: work("Bytes (Write)", "Operations (Write)", "Total Time (Write)")?,
        busy: None,
    })
}

/// The mounted filesystems, as the kernel last knew them, so a dead share isn't asked.
pub fn mounts() -> Vec<Mount> {
    let ask = |room: &mut [MaybeUninit<libc::statfs>]| {
        let bytes = libc::c_int::try_from(size_of_val(room)).ok()?;
        let into = if room.is_empty() {
            ptr::null_mut()
        } else {
            room.as_mut_ptr().cast()
        };
        #[allow(unsafe_code)]
        // SAFETY: into is null with no bytes, which only counts, or has that many bytes.
        let count = unsafe { libc::getfsstat(into, bytes, libc::MNT_NOWAIT) };
        usize::try_from(count).ok()
    };
    // Room for those mounted between the two calls.
    let Some(count) = ask(&mut []) else {
        return Vec::new();
    };
    let mut room = vec![MaybeUninit::<libc::statfs>::zeroed(); count + 64];
    let count = ask(&mut room).unwrap_or_default();
    room.into_iter()
        .take(count)
        .map(|one| {
            #[allow(unsafe_code)]
            // SAFETY: the struct is plain integers and arrays, zeroed and then filled.
            mount(&unsafe { one.assume_init() })
        })
        .collect()
}

fn mount(found: &libc::statfs) -> Mount {
    let mountpoint = text(&found.f_mntonname);
    Mount {
        id: mountpoint.clone(),
        device: text(&found.f_mntfromname),
        path: PathBuf::from(&mountpoint),
        mountpoint,
        fs_type: text(&found.f_fstypename),
        read_only: found.f_flags & libc::MNT_RDONLY.cast_unsigned() != 0,
    }
}

/// The characters before the first NUL.
fn text(chars: &[c_char]) -> String {
    let bytes = chars.iter().map(|c| c.cast_unsigned());
    let bytes: Vec<u8> = bytes.take_while(|&c| c != 0).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// The room on the filesystem at `path`. The volumes of one APFS container share what is free, and
/// macOS counts the other volumes' data as free to root alone, so none is given as reserved there.
///
/// # Errors
///
/// Returns why the OS doesn't say.
pub fn space(path: &Path) -> std::io::Result<Space> {
    let found = rustix::fs::statfs(path)?;
    let space = Space::of_blocks(
        found.f_bsize.into(),
        (found.f_blocks, found.f_bfree, found.f_bavail),
        (found.f_files, found.f_ffree),
    );
    Ok(if text(&found.f_fstypename) == "apfs" {
        space.without_reserved()
    } else {
        space
    })
}

/// Every interface's index and name.
fn interfaces() -> Vec<(u32, String)> {
    #[allow(unsafe_code)]
    // SAFETY: the call takes no arguments, and the list it returns is freed below.
    let list = unsafe { libc::if_nameindex() };
    if list.is_null() {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut entry = list;
    loop {
        #[allow(unsafe_code)]
        // SAFETY: the list ends with an entry whose index is 0, and entry stops there.
        let item = unsafe { &*entry };
        if item.if_index == 0 || item.if_name.is_null() {
            break;
        }
        #[allow(unsafe_code)]
        // SAFETY: a listed name is a NUL-terminated string that lives until the list is freed.
        let name = unsafe { CStr::from_ptr(item.if_name) };
        found.push((item.if_index, name.to_string_lossy().into_owned()));
        #[allow(unsafe_code)]
        // SAFETY: the entry before the terminator has one after it.
        let next = unsafe { entry.add(1) };
        entry = next;
    }
    #[allow(unsafe_code)]
    // SAFETY: list came from if_nameindex, and nothing reads it after this.
    unsafe {
        libc::if_freenameindex(list);
    }
    found
}

/// The interface's traffic, as its 64-bit MIB counters give it. macOS counts no packet dropped on
/// transmit.
fn interface(index: u32, name: String) -> Option<Interface> {
    let mut mib = [
        libc::CTL_NET,
        libc::PF_LINK,
        libc::NETLINK_GENERIC,
        libc::IFMIB_IFDATA,
        libc::c_int::try_from(index).ok()?,
        libc::IFDATA_GENERAL,
    ];
    let mut data = MaybeUninit::<libc::ifmibdata>::zeroed();
    let mut len = size_of::<libc::ifmibdata>();
    #[allow(unsafe_code)]
    // SAFETY: mib names six levels, data has len bytes for the answer, and no new value is set.
    let status = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            u32::try_from(mib.len()).ok()?,
            data.as_mut_ptr().cast(),
            &raw mut len,
            ptr::null_mut(),
            0,
        )
    };
    if status != 0 {
        return None;
    }
    #[allow(unsafe_code)]
    // SAFETY: the struct is plain integers and arrays, zeroed and then filled.
    let counts = unsafe { data.assume_init() }.ifmd_data;
    Some(Interface {
        name,
        received: Traffic {
            bytes: counts.ifi_ibytes,
            packets: counts.ifi_ipackets,
            errors: counts.ifi_ierrors,
            dropped: Some(counts.ifi_iqdrops),
        },
        transmitted: Traffic {
            bytes: counts.ifi_obytes,
            packets: counts.ifi_opackets,
            errors: counts.ifi_oerrors,
            dropped: None,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticks_count_from_the_first_read_and_across_a_wrap() {
        let mut counted = Counted::start([u32::MAX - 5, 20, 30], SystemTime::UNIX_EPOCH);
        // user, system and idle ticks read, their milliseconds so far
        let reads = [
            ([u32::MAX - 5, 20, 30], [0, 0, 0]),
            ([4, 20, 130], [100, 0, 1000]),
            ([5, 21, 130], [110, 10, 1000]),
        ];
        for (ticks, want) in reads {
            let times = counted.advance(ticks, 100);
            let got: Vec<_> = times.iter().map(|(m, t)| (m, t.as_millis())).collect();
            let want: Vec<_> = MODES.into_iter().zip(want).collect();
            assert_eq!(got, want, "{ticks:?}");
        }
    }

    /// Readings from this host, held to what must be true anywhere.
    #[test]
    fn this_host_reads() {
        let extras = Extras {
            per_cpu: true,
            pressure: false,
        };
        let first = read(extras);
        assert_eq!(first.left_out.len(), 1, "{:?}", first.left_out);
        let idle = |got: &HostReading| got.cpu.as_ref().and_then(|cpu| cpu.get(CpuMode::Idle));
        assert_eq!(idle(&first), Some(Duration::ZERO));
        let spent = |got: &HostReading| -> Duration {
            let cpu = got.cpu.as_ref().unwrap();
            MODES.iter().filter_map(|&mode| cpu.get(mode)).sum()
        };
        // The kernel can give the same answer for a second.
        let mut second = read(extras);
        for _ in 0..100 {
            if spent(&second) > spent(&first) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
            second = read(extras);
        }
        assert!(spent(&second) > spent(&first));
        assert_eq!(first.cpu_from, second.cpu_from);
        assert!(second.booted.is_some_and(|at| at < SystemTime::now()));
        assert!(second.cpus.is_some_and(|n| n > 0));
        assert!(second.load.is_some());
        assert!(second.memory.is_some_and(|m| m.used > 0 && m.free > 0));
        assert!(second.processes[0].1 > 10, "{:?}", second.processes);
        let is_disk = |one: &Disk| one.name.starts_with("disk") && one.read.bytes > 0;
        let disks = disks();
        assert!(disks.iter().any(is_disk), "{disks:?}");
        let names: Vec<&str> = second.interfaces.iter().map(|i| i.name.as_str()).collect();
        assert!(names.contains(&"lo0"), "{names:?}");

        let mounts = mounts();
        let root = mounts.iter().find(|mount| mount.mountpoint == "/");
        let root = root.expect("a root");
        assert_eq!(root.fs_type, "apfs");
        assert!(space(&root.path).expect("statfs reads").used > 0);
        assert!(space(Path::new("/no/such/place")).is_err());
    }
}
