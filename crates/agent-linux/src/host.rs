// Project:   hyperi-agent
// File:      crates/agent-linux/src/host.rs
// Purpose:   The host's CPU, memory, disks, interfaces, processes and mounts, read from /proc
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The host's figures, read from `/proc` and `/sys`.
//!
//! Mounts and interfaces are read as process 1 has them. The agent's own service has a mount
//! table where the root is read-only and folders are mounted over each other, which isn't the
//! host's.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use agent_core::host::{
    CpuMode, CpuTimes, Disk, DiskWork, Extras, HostReading, Interface, Mount, Space, Traffic, Used,
};

/// The columns of a `cpu` line, after its name. Guest time is left out because the kernel
/// already counts it in `user` and `nice`. Softirq folds into the interrupt mode, the one
/// conventions have for time spent in interrupts.
const STAT_MODES: [CpuMode; 8] = [
    CpuMode::User,
    CpuMode::Nice,
    CpuMode::System,
    CpuMode::Idle,
    CpuMode::Iowait,
    CpuMode::Interrupt,
    CpuMode::Interrupt,
    CpuMode::Steal,
];

/// `/proc/diskstats` counts sectors of this size whatever the disk's own is.
const SECTOR_BYTES: u64 = 512;

/// The host's process namespace has this number on every Linux, set in the kernel's source.
const HOST_PID_NAMESPACE: &str = "pid:[4026531836]";

/// How many of a processor's ticks `/proc` counts in a second, on every architecture built for.
const TICKS: u64 = 100;

/// What process 1 is called on a host, or in a container run as one. `s6-svscan` is process 1 in
/// containers that hold one program, so it isn't here.
const INIT_NAMES: [&str; 6] = ["systemd", "init", "runit", "openrc-init", "procd", "dinit"];

/// The states a process is counted under.
const STATES: [&str; 4] = ["defunct", "running", "sleeping", "stopped"];

/// The files of `/proc/pressure`, and the metric of each line read from them.
const PRESSURES: [(&str, &[(&str, &str)]); 4] = [
    ("cpu", &[("some", "system.cpu.linux.pressure.some_time")]),
    (
        "io",
        &[
            ("some", "system.io.linux.pressure.some_time"),
            ("full", "system.io.linux.pressure.full_time"),
        ],
    ),
    ("irq", &[("full", "system.irq.linux.pressure.full_time")]),
    (
        "memory",
        &[
            ("some", "system.memory.linux.pressure.some_time"),
            ("full", "system.memory.linux.pressure.full_time"),
        ],
    ),
];

const NO_PRESSURE: &str =
    "this kernel gives no pressure figures, which metrics.host.pressure asks for";

const UNCOUNTED_PROCESSES: &str = "this account can't read every process, so none is counted";

const IN_A_CONTAINER: &str = "this is a container with no init system, so its interfaces, processes and filesystems aren't the host's: share the host's process and network namespaces to send them";
const HIDDEN_PROCESSES: &str =
    "/proc is mounted with hidepid, which can hide other accounts' processes, so none is counted";

/// Reads everything but the filesystems.
pub fn read(extras: Extras) -> HostReading {
    let stat = text("/proc/stat");
    let meminfo = text("/proc/meminfo");
    let mut got = HostReading {
        booted: parse_btime(&stat),
        cpu: cpu_line(&stat, "cpu").and_then(parse_cpu),
        cpu_from: None,
        per_cpu: if extras.per_cpu {
            parse_cpus(&stat)
        } else {
            Vec::new()
        },
        cpus: count_cpus(&stat),
        load: parse_load(&text("/proc/loadavg")),
        memory: parse_used(&meminfo, "MemTotal:", "MemAvailable:"),
        paging: parse_used(&meminfo, "SwapTotal:", "SwapFree:"),
        disks: Vec::new(),
        interfaces: Vec::new(),
        processes: Vec::new(),
        pressure: if extras.pressure {
            pressure(Path::new("/proc/pressure"))
        } else {
            Vec::new()
        },
        left_out: Vec::new(),
    };
    if extras.pressure && got.pressure.is_empty() {
        got.left_out.push(NO_PRESSURE);
    }
    if in_a_container() {
        got.left_out.push(IN_A_CONTAINER);
        return got;
    }
    // With `hidepid` only root can read process 1's, and the agent's own is the host's too.
    got.interfaces = std::fs::read_to_string("/proc/1/net/dev").map_or_else(
        |_| parse_net_dev(&text("/proc/self/net/dev")),
        |of| parse_net_dev(&of),
    );
    if hides_processes(&text("/proc/self/mountinfo")) {
        got.left_out.push(HIDDEN_PROCESSES);
    } else if let Some(states) = processes() {
        got.processes = states;
    } else {
        got.left_out.push(UNCOUNTED_PROCESSES);
    }
    got
}

/// The disks' work since boot, the host's in a container too.
pub fn read_disks() -> Vec<Disk> {
    parse_disks(&text("/proc/diskstats"), &disk_kind)
}

/// The room on the filesystem at `path`.
///
/// # Errors
///
/// Returns why the OS doesn't say.
pub fn space(path: &Path) -> std::io::Result<Space> {
    let found = rustix::fs::statvfs(path)?;
    Ok(Space::of_blocks(
        found.f_frsize,
        (found.f_blocks, found.f_bfree, found.f_bavail),
        (found.f_files, found.f_ffree),
    ))
}

/// The mounted filesystems as the host has them, those this process can reach.
pub fn mounts() -> Vec<Mount> {
    if in_a_container() {
        return Vec::new();
    }
    let own = text("/proc/self/mountinfo");
    let host = text("/proc/1/mountinfo");
    if host.is_empty() {
        parse_mounts(&own, &own, false)
    } else {
        parse_mounts(&host, &own, true)
    }
}

/// The file, or nothing where it can't be read, which leaves out what it would have given. A mount
/// point can hold any bytes, and one that isn't UTF-8 costs itself alone.
fn text(path: &str) -> String {
    let bytes = std::fs::read(path).unwrap_or_default();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Whether process 1 is a container's program and not an init system.
fn in_a_container() -> bool {
    let namespace = std::fs::read_link("/proc/self/ns/pid").unwrap_or_default();
    is_a_container(&namespace.to_string_lossy(), text("/proc/1/comm").trim())
}

fn is_a_container(namespace: &str, first: &str) -> bool {
    namespace.starts_with("pid:") && namespace != HOST_PID_NAMESPACE && !INIT_NAMES.contains(&first)
}

/// What follows `name` on its line of `/proc/stat`.
fn cpu_line<'a>(stat: &'a str, name: &str) -> Option<&'a str> {
    stat.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
}

/// One `cpu` line's modes. A kernel with fewer columns gives fewer modes, and a column that isn't
/// a number makes the whole line unreadable.
fn parse_cpu(line: &str) -> Option<CpuTimes> {
    let mut times = CpuTimes::default();
    for (mode, column) in STAT_MODES.into_iter().zip(line.split_whitespace()) {
        times.add(mode, of_ticks(column.parse().ok()?));
    }
    times.get(CpuMode::Idle)?;
    Some(times)
}

fn of_ticks(count: u64) -> Duration {
    Duration::from_secs(count / TICKS) + Duration::from_millis(count % TICKS * (1000 / TICKS))
}

/// The number and the figures of each `cpuN` line.
fn numbered(stat: &str) -> impl Iterator<Item = (u32, &str)> {
    stat.lines().filter_map(|line| {
        let (number, figures) = line.strip_prefix("cpu")?.split_once(' ')?;
        Some((number.parse().ok()?, figures))
    })
}

fn parse_cpus(stat: &str) -> Vec<(u32, CpuTimes)> {
    numbered(stat)
        .filter_map(|(number, figures)| Some((number, parse_cpu(figures)?)))
        .collect()
}

fn count_cpus(stat: &str) -> Option<u32> {
    let count = u32::try_from(numbered(stat).count()).ok()?;
    (count > 0).then_some(count)
}

fn parse_btime(stat: &str) -> Option<SystemTime> {
    let seconds = stat.lines().find_map(|line| line.strip_prefix("btime "))?;
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds.trim().parse().ok()?))
}

fn parse_load(loadavg: &str) -> Option<[f64; 3]> {
    let mut figures = loadavg.split_whitespace().map(str::parse);
    let mut next = || figures.next()?.ok();
    Some([next()?, next()?, next()?])
}

/// The use of what `/proc/meminfo` calls `total`, with `free` of it left. None where there is
/// none of it or a line is missing, as `MemAvailable` is on a kernel before 3.14.
fn parse_used(meminfo: &str, total: &str, free: &str) -> Option<Used> {
    let bytes = |name: &str| {
        let line = meminfo.lines().find_map(|line| line.strip_prefix(name))?;
        let kib: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
        kib.checked_mul(1024)
    };
    let total = bytes(total)?;
    (total > 0).then_some(Used::of(total, bytes(free)?))
}

/// What a block device is, which its name doesn't tell for certain.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DiskKind {
    /// A disk of its own.
    Whole,
    /// A device made of others, such as a logical volume, by the name an administrator gave it.
    Layered(String),
    /// A partition, a loop or memory device, an optical drive, or an empty one.
    Ignored,
}

fn disk_kind(name: &str) -> DiskKind {
    kind_in(Path::new("/sys/class/block"), name)
}

/// What the folders of `sys` say `name` is.
fn kind_in(sys: &Path, name: &str) -> DiskKind {
    if is_optical(name) {
        return DiskKind::Ignored;
    }
    let dir = sys.join(name.replace('/', "!"));
    let is_set = |file: &str| {
        std::fs::read_to_string(dir.join(file)).is_ok_and(|text| !matches!(text.trim(), "" | "0"))
    };
    if dir.join("partition").exists() || is_set("hidden") || !is_set("size") {
        return DiskKind::Ignored;
    }
    let made_of = std::fs::read_dir(dir.join("slaves")).is_ok_and(|mut one| one.next().is_some());
    if made_of {
        let given = std::fs::read_to_string(dir.join("dm/name")).unwrap_or_default();
        let given = given.trim();
        return DiskKind::Layered(if given.is_empty() { name } else { given }.to_owned());
    }
    // A disk has a device behind it. Loop, memory and compressed-memory devices have none.
    if dir.join("device").exists() {
        DiskKind::Whole
    } else {
        DiskKind::Ignored
    }
}

/// Whether `name` is the kernel's for an optical drive, which has a size with no disc in it.
fn is_optical(name: &str) -> bool {
    (name.strip_prefix("sr"))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The disks of `/proc/diskstats`. A line that doesn't parse is left out.
fn parse_disks(diskstats: &str, kind: &dyn Fn(&str) -> DiskKind) -> Vec<Disk> {
    diskstats
        .lines()
        .filter_map(|line| {
            let mut columns = line.split_whitespace().skip(2);
            let name = columns.next()?;
            let counts: Vec<u64> = columns.map_while(|n| n.parse().ok()).collect();
            let [
                reads,
                _,
                sectors_read,
                read_ms,
                writes,
                _,
                sectors_written,
                write_ms,
                _,
                busy_ms,
                ..,
            ] = counts[..]
            else {
                return None;
            };
            let (name, layered) = match kind(name) {
                DiskKind::Whole => (name.to_owned(), false),
                DiskKind::Layered(given) => (given, true),
                DiskKind::Ignored => return None,
            };
            let work = |operations, sectors: u64, ms| DiskWork {
                bytes: sectors.saturating_mul(SECTOR_BYTES),
                operations: Some(operations),
                time: Some(Duration::from_millis(ms)),
            };
            Some(Disk {
                name,
                layered,
                read: work(reads, sectors_read, read_ms),
                written: work(writes, sectors_written, write_ms),
                busy: Some(Duration::from_millis(busy_ms)),
            })
        })
        .collect()
}

/// The interfaces of a `/proc/PID/net/dev`. A line that doesn't parse is left out.
fn parse_net_dev(text: &str) -> Vec<Interface> {
    text.lines()
        .filter_map(|line| {
            let (name, counters) = line.split_once(':')?;
            let counters: Vec<u64> = counters
                .split_whitespace()
                .map(str::parse)
                .collect::<Result<_, _>>()
                .ok()?;
            let way = |first: usize| {
                Some(Traffic {
                    bytes: *counters.get(first)?,
                    packets: *counters.get(first + 1)?,
                    errors: *counters.get(first + 2)?,
                    dropped: Some(*counters.get(first + 3)?),
                })
            };
            Some(Interface {
                name: name.trim().to_owned(),
                received: way(0)?,
                transmitted: way(8)?,
            })
        })
        .collect()
}

/// Processes by state, with 0 of one none is in. None when one of them can't be read, as the rest
/// aren't all of them.
fn processes() -> Option<Vec<(Option<&'static str>, u64)>> {
    let entries = std::fs::read_dir("/proc").ok()?;
    let mut states = BTreeMap::from(STATES.map(|state| (state, 0)));
    for entry in entries {
        // A list that stops part way is no count.
        let entry = entry.ok()?;
        let name = entry.file_name();
        if !name.as_encoded_bytes().iter().all(u8::is_ascii_digit) {
            continue;
        }
        let stat = match std::fs::read(entry.path().join("stat")) {
            Ok(stat) => stat,
            // It ended since the folder was listed.
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => continue,
            Err(_) => return None,
        };
        let state = process_state(&String::from_utf8_lossy(&stat))?;
        *states.entry(state).or_insert(0) += 1;
    }
    let states = states.into_iter();
    Some(states.map(|(state, count)| (Some(state), count)).collect())
}

/// Whether the `/proc` in `mountinfo` is mounted with `hidepid`.
fn hides_processes(mountinfo: &str) -> bool {
    mountinfo.lines().filter_map(Mounted::parse).any(|one| {
        let hides = |option: &str| {
            option
                .strip_prefix("hidepid=")
                .is_some_and(|how| !matches!(how, "0" | "off"))
        };
        one.mountpoint == "/proc" && one.super_options.split(',').any(hides)
    })
}

/// The conventions' `process.state` for the letter after the program's name, which is in
/// brackets and can hold any character.
fn process_state(stat: &str) -> Option<&'static str> {
    let (_, rest) = stat.rsplit_once(')')?;
    match rest.trim_start().chars().next()? {
        'R' => Some("running"),
        'T' | 't' => Some("stopped"),
        'Z' | 'X' | 'x' => Some("defunct"),
        _ => Some("sleeping"),
    }
}

/// The time work waited since boot. A kernel can have the files and refuse to read them.
fn pressure(dir: &Path) -> Vec<(&'static str, Duration)> {
    let mut found = Vec::new();
    for (file, lines) in PRESSURES {
        // Read once, as two reads are of two moments.
        let text = std::fs::read_to_string(dir.join(file)).unwrap_or_default();
        for &(share, metric) in lines {
            found.extend(parse_pressure(&text, share).map(|time| (metric, time)));
        }
    }
    found
}

/// The `total` of the line that begins with `share`, in microseconds.
fn parse_pressure(text: &str, share: &str) -> Option<Duration> {
    let line = text.lines().find_map(|line| line.strip_prefix(share))?;
    let total = line
        .split_whitespace()
        .find_map(|one| one.strip_prefix("total="))?;
    Some(Duration::from_micros(total.parse().ok()?))
}

/// One line of a mountinfo file.
struct Mounted<'a> {
    mount: &'a str,
    /// The mount it is on.
    parent: &'a str,
    /// The filesystem's major and minor number.
    id: &'a str,
    /// The folder of the filesystem that is mounted, `/` for all of it.
    root: &'a str,
    mountpoint: String,
    options: &'a str,
    fs_type: &'a str,
    source: String,
    super_options: &'a str,
}

impl<'a> Mounted<'a> {
    fn parse(line: &'a str) -> Option<Self> {
        let (mount, filesystem) = line.split_once(" - ")?;
        let mut mount = mount.split(' ');
        let mut filesystem = filesystem.split(' ');
        Some(Self {
            mount: mount.next()?,
            parent: mount.next()?,
            id: mount.next()?,
            root: mount.next()?,
            mountpoint: unescaped(mount.next()?),
            options: mount.next()?,
            fs_type: filesystem.next()?,
            source: unescaped(filesystem.next()?),
            super_options: filesystem.next().unwrap_or_default(),
        })
    }
}

/// A path as it is, from one where the kernel writes a space, tab, newline or backslash as a
/// backslash and three octal digits.
fn unescaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('\\') {
        out.push_str(before);
        let code = after.get(..3).and_then(|d| u8::from_str_radix(d, 8).ok());
        if let Some(code) = code {
            out.push(char::from(code));
            rest = &after[3..];
        } else {
            out.push('\\');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// The mounts of `host`, with where `own` has the filesystem of each, the shortest path first and
/// all of a filesystem before a folder of it. One this process has nowhere, or that is under
/// another mount, is left out, as its path leads to another filesystem.
///
/// Where `host` isn't process 1's, a mount's own `ro` can be the sandbox's, so the filesystem's
/// alone counts.
fn parse_mounts(host: &str, own: &str, is_hosts: bool) -> Vec<Mount> {
    let mut reached: HashMap<&str, String> = HashMap::new();
    for mine in in_sight(own) {
        let path = reached
            .entry(mine.id)
            .or_insert_with(|| mine.mountpoint.clone());
        if mine.mountpoint.len() < path.len() {
            *path = mine.mountpoint;
        }
    }
    let is_ro = |options: &str| options.split(',').any(|option| option == "ro");
    let mut all = in_sight(host);
    all.sort_by_key(|one| (one.mountpoint.len(), one.root != "/"));
    all.into_iter()
        .filter_map(|one| {
            Some(Mount {
                path: PathBuf::from(reached.get(one.id)?),
                id: one.id.to_owned(),
                device: one.source,
                mountpoint: one.mountpoint,
                fs_type: one.fs_type.to_owned(),
                read_only: is_ro(one.super_options) || (is_hosts && is_ro(one.options)),
            })
        })
        .collect()
}

/// The mounts of `mountinfo` that their own path leads to. The list's order says nothing, as a
/// mount that is moved keeps its place in it.
fn in_sight(mountinfo: &str) -> Vec<Mounted<'_>> {
    let all: Vec<Mounted<'_>> = mountinfo.lines().filter_map(Mounted::parse).collect();
    let by_mount: HashMap<&str, &Mounted<'_>> = all.iter().map(|one| (one.mount, one)).collect();
    // Which folder of which mount has another on it.
    let covered: HashSet<(&str, &Path)> = (all.iter())
        .filter(|one| one.parent != one.mount)
        .map(|one| (one.parent, Path::new(&one.mountpoint)))
        .collect();
    let is_reached = |at: usize| {
        let mut one = &all[at];
        // A chain is no longer than the list, whatever the kernel says.
        for _ in 0..all.len() {
            let on = by_mount.get(one.parent).filter(|on| on.mount != one.mount);
            let Some(&on) = on else { return true };
            let (at, base) = (Path::new(&one.mountpoint), Path::new(&on.mountpoint));
            // On the very root of the other, it is where that one is.
            let mut above = (at.ancestors().skip(1)).take_while(|up| up.starts_with(base));
            if at != base && above.any(|up| covered.contains(&(on.mount, up))) {
                return false;
            }
            one = on;
        }
        true
    };
    let is_seen = |at: usize| {
        let one = &all[at];
        let is_covered = covered.contains(&(one.mount, Path::new(&one.mountpoint)));
        // A name that isn't text can turn into that of a folder beside it.
        let is_text = !one.mountpoint.contains(char::REPLACEMENT_CHARACTER);
        !is_covered && is_text && is_reached(at)
    };
    let seen: Vec<bool> = (0..all.len()).map(is_seen).collect();
    (all.into_iter().zip(seen))
        .filter_map(|(one, seen)| seen.then_some(one))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT: &str = "\
cpu  4705 150 1120 16250 520 12 30 7 900 40
cpu0 2350 75 560 8125 260 6 15 3 0 0
cpu11 2355 75 560 8125 260 6 15 4 0 0
intr 8801234 0 9
ctxt 14512
btime 1700000000
";

    #[test]
    fn stat_gives_each_mode_in_seconds_with_softirq_in_interrupt_and_guest_left_out() {
        let line = cpu_line(STAT, "cpu").unwrap();
        let times = parse_cpu(line).unwrap();
        let got: Vec<_> = times.iter().map(|(m, t)| (m, t.as_millis())).collect();
        assert_eq!(
            got,
            [
                (CpuMode::User, 47_050),
                (CpuMode::Nice, 1_500),
                (CpuMode::System, 11_200),
                (CpuMode::Idle, 162_500),
                (CpuMode::Iowait, 5_200),
                (CpuMode::Interrupt, 420),
                (CpuMode::Steal, 70),
            ]
        );
        assert_eq!(count_cpus(STAT), Some(2));
        let numbers: Vec<_> = parse_cpus(STAT).into_iter().map(|(n, _)| n).collect();
        assert_eq!(numbers, [0, 11]);
        let booted = parse_btime(STAT).unwrap();
        let since = booted.duration_since(SystemTime::UNIX_EPOCH).unwrap();
        assert_eq!(since.as_secs(), 1_700_000_000);
    }

    #[test]
    fn a_stat_that_is_not_readable_gives_nothing_and_a_short_one_gives_fewer_modes() {
        // text, modes read
        let cases = [
            ("", None),
            ("intr 1 2 3\n", None),
            ("cpu  1 2 x 4\n", None),
            ("cpu  1 2 3\n", None),
            ("cpu  1 2 3 4\n", Some(4)),
            ("cpu  1 2 3 4 5 6 7\n", Some(6)),
        ];
        for (text, want) in cases {
            let times = cpu_line(text, "cpu").and_then(parse_cpu);
            assert_eq!(times.map(|t| t.iter().count()), want, "{text:?}");
        }
        assert_eq!((count_cpus(""), parse_btime("")), (None, None));
    }

    #[test]
    fn load_and_meminfo_give_figures_only_when_every_part_is_there() {
        assert_eq!(
            parse_load("0.18 0.40 10.05 1/812 99\n"),
            Some([0.18, 0.40, 10.05])
        );
        assert_eq!(parse_load("0.18 0.40"), None);
        let meminfo =
            "MemTotal: 8 kB\nMemFree: 1 kB\nMemAvailable: 6 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n";
        let memory = parse_used(meminfo, "MemTotal:", "MemAvailable:");
        assert_eq!(memory, Some(Used::of(8192, 6144)));
        let swap = parse_used(meminfo, "SwapTotal:", "SwapFree:");
        assert_eq!(swap, None, "no swap");
        let old = parse_used("MemTotal: 8 kB\n", "MemTotal:", "MemAvailable:");
        assert_eq!(old, None, "a kernel with no MemAvailable");
    }

    #[test]
    fn diskstats_give_whole_disks_and_layered_ones_in_bytes_and_time() {
        let text = "\
 259 0 nvme0n1 100 5 2000 300 50 6 4000 700 0 900 1000 0 0 0 0 0 0
 259 1 nvme0n1p1 90 5 1900 290 40 6 3900 690 0 880 980
 253 0 dm-0 80 0 1800 280 30 0 3800 680 0 860 960
 7 0 loop0 1 0 2 0 0 0 0 0 0 0 0
 8 0 sda 1 2 3
";
        let kind = |name: &str| match name {
            "nvme0n1" | "sda" => DiskKind::Whole,
            "dm-0" => DiskKind::Layered("vg-root".into()),
            _ => DiskKind::Ignored,
        };
        let work = |bytes, operations, ms| DiskWork {
            bytes,
            operations: Some(operations),
            time: Some(Duration::from_millis(ms)),
        };
        let whole = Disk {
            name: "nvme0n1".into(),
            layered: false,
            read: work(1_024_000, 100, 300),
            written: work(2_048_000, 50, 700),
            busy: Some(Duration::from_millis(900)),
        };
        let volume = Disk {
            name: "vg-root".into(),
            layered: true,
            read: work(921_600, 80, 280),
            written: work(1_945_600, 30, 680),
            busy: Some(Duration::from_millis(860)),
        };
        assert_eq!(parse_disks(text, &kind), [whole, volume]);
    }

    #[test]
    fn net_dev_gives_each_interfaces_traffic_and_skips_the_header_and_a_bad_line() {
        let text = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
  eth0: 987654 4321 2 17 0 0 0 5 123456 2100 1 9 0 0 0 0
veth0123abc:5 1 0 3 0 0 0 0 6 1 0 4 0 0 0 0
  bad0: 1 2 3
";
        let way = |bytes, packets, errors, dropped| Traffic {
            bytes,
            packets,
            errors,
            dropped: Some(dropped),
        };
        let want = [
            ("eth0", way(987_654, 4321, 2, 17), way(123_456, 2100, 1, 9)),
            ("veth0123abc", way(5, 1, 0, 3), way(6, 1, 0, 4)),
        ];
        let want = want.map(|(name, received, transmitted)| Interface {
            name: name.into(),
            received,
            transmitted,
        });
        assert_eq!(parse_net_dev(text), want);
    }

    #[test]
    fn a_process_state_is_the_letter_after_the_last_bracket() {
        // line, state
        let cases = [
            ("1 (systemd) S 0 1", Some("sleeping")),
            ("2 (a) Z (b) R 0 1", Some("running")),
            ("3 (x) Z 1", Some("defunct")),
            ("4 (x) T 1", Some("stopped")),
            ("5 (x) D 1", Some("sleeping")),
            ("6 x R 1", None),
            ("7 (x)", None),
        ];
        for (line, want) in cases {
            assert_eq!(process_state(line), want, "{line}");
        }
    }

    #[test]
    fn hidepid_and_a_container_are_told_apart_from_a_host() {
        let proc = |options: &str| format!("22 1 0:21 / /proc rw,nosuid - proc proc rw{options}\n");
        for (options, want) in [
            ("", false),
            (",hidepid=0", false),
            (",gid=4,hidepid=2", true),
            (",hidepid=invisible", true),
        ] {
            assert_eq!(hides_processes(&proc(options)), want, "{options}");
        }
        // process namespace, process 1, container
        for (namespace, first, want) in [
            (HOST_PID_NAMESPACE, "bash", false),
            ("pid:[4026532841]", "nginx", true),
            ("pid:[4026532841]", "systemd", false),
            ("pid:[4026532841]", "s6-svscan", true),
            ("", "nginx", false),
        ] {
            assert_eq!(
                is_a_container(namespace, first),
                want,
                "{namespace} {first}"
            );
        }
    }

    #[test]
    fn pressure_is_the_total_of_the_asked_line() {
        let text = "some avg10=0.27 avg60=0.57 avg300=0.30 total=1500000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=20\n";
        assert_eq!(
            parse_pressure(text, "some"),
            Some(Duration::from_millis(1500))
        );
        assert_eq!(
            parse_pressure(text, "full"),
            Some(Duration::from_micros(20))
        );
        assert_eq!(parse_pressure("some avg10=0.00\n", "some"), None);
        assert_eq!(pressure(Path::new("/no/such/folder")), []);
    }

    #[test]
    fn an_optical_drive_is_no_disk() {
        for (name, want) in [("sr0", true), ("sr12", true), ("sr", false), ("sra", false)] {
            assert_eq!(is_optical(name), want, "{name}");
        }
    }

    #[test]
    fn a_disk_is_told_by_what_sys_has_of_it() {
        let sys = tempfile::tempdir().unwrap();
        let layered = |name: &str| DiskKind::Layered(name.into());
        // The name, its files, and what it is. A file with no text is a folder.
        let cases = [
            (
                "sda",
                &[("size", "2048\n"), ("device", "")][..],
                DiskKind::Whole,
            ),
            (
                "cciss/c0d0",
                &[("size", "2048"), ("device", "")],
                DiskKind::Whole,
            ),
            (
                "sda1",
                &[("size", "1024"), ("partition", "1"), ("device", "")],
                DiskKind::Ignored,
            ),
            (
                "nvme0c0n1",
                &[("size", "9"), ("hidden", "1"), ("device", "")],
                DiskKind::Ignored,
            ),
            ("sdb", &[("size", "0"), ("device", "")], DiskKind::Ignored),
            (
                "sr0",
                &[("size", "2097151"), ("device", "")],
                DiskKind::Ignored,
            ),
            ("loop0", &[("size", "8")], DiskKind::Ignored),
            (
                "dm-0",
                &[("size", "8"), ("slaves/sda", ""), ("dm/name", "vg-root\n")],
                layered("vg-root"),
            ),
            ("md0", &[("size", "8"), ("slaves/sda", "")], layered("md0")),
        ];
        for (name, files, want) in cases {
            let dir = sys.path().join(name.replace('/', "!"));
            for (file, text) in files {
                let path = dir.join(file);
                if text.is_empty() {
                    std::fs::create_dir_all(path).unwrap();
                } else {
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    std::fs::write(path, text).unwrap();
                }
            }
            assert_eq!(kind_in(sys.path(), name), want, "{name}");
        }
    }

    const HOST: &str = r"22 1 259:4 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
33 22 0:28 / /run rw,nosuid shared:13 - tmpfs tmpfs rw,size=1
40 22 259:1 /home /home rw,relatime shared:30 - xfs /dev/nvme1n1 rw,attr2
41 22 259:1 / /srv/data rw,relatime shared:31 - xfs /dev/nvme1n1 rw,attr2
42 22 8:1 / /mnt/a\040b ro,relatime shared:32 - ext4 /dev/sda1 rw
43 22 8:17 / /mnt/c rw,relatime shared:33 - ext4 /dev/sdb1 ro
44 22 8:33 / /mnt/gone rw,relatime shared:34 - ext4 /dev/sdc1 rw
";

    /// What a service with `ProtectSystem=strict` has, which lacks the last.
    const OWN: &str = r"90 1 259:4 / / ro,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
91 90 259:4 /var/lib/x /var/lib/x rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
92 90 259:1 /home /home ro,relatime shared:30 - xfs /dev/nvme1n1 rw,attr2
93 90 0:28 / /run ro - tmpfs tmpfs rw
94 90 8:1 / /mnt/a\040b ro,relatime - ext4 /dev/sda1 rw
95 90 8:17 / /mnt/c ro,relatime - ext4 /dev/sdb1 ro
";

    #[test]
    fn mounts_are_the_hosts_and_never_the_sandboxs() {
        let short = |all: Vec<Mount>| -> Vec<(String, String, bool)> {
            let one = |m: Mount| (m.mountpoint, m.path.display().to_string(), m.read_only);
            let mut all: Vec<_> = all.into_iter().map(one).collect();
            all.sort();
            all
        };
        let row = |at: &str, path: &str, ro| (at.to_owned(), path.to_owned(), ro);
        assert_eq!(
            short(parse_mounts(HOST, OWN, true)),
            [
                row("/", "/", false),
                row("/home", "/home", false),
                row("/mnt/a b", "/mnt/a b", true),
                row("/mnt/c", "/mnt/c", true),
                row("/run", "/run", false),
                // The same filesystem again, by the shortest path that leads to it here.
                row("/srv/data", "/home", false),
            ]
        );
        // With the host's own table out of reach, the sandbox's `ro` is not the disk's.
        assert_eq!(
            short(parse_mounts(OWN, OWN, false)),
            [
                row("/", "/", false),
                row("/home", "/home", false),
                row("/mnt/a b", "/mnt/a b", false),
                row("/mnt/c", "/mnt/c", true),
                row("/run", "/run", false),
                row("/var/lib/x", "/", false),
            ]
        );
        // Of two paths as long, the one with the whole filesystem goes first.
        let even = "1 0 8:1 / / rw - ext4 a rw\n2 1 8:2 /in /aa rw - ext4 b rw\n3 1 8:2 / /bb rw - ext4 b rw\n";
        let found = parse_mounts(even, even, true);
        let order: Vec<&str> = found.iter().map(|one| one.mountpoint.as_str()).collect();
        assert_eq!(order, ["/", "/bb", "/aa"]);
    }

    #[test]
    fn a_mount_under_another_is_never_read_through_its_path() {
        // The host's mounts, those of the agent's own table, and the filesystems told.
        let cases = [
            // A disk mounted over the folder an older one was mounted in.
            (
                "1 0 8:1 / / rw - ext4 a rw\n2 1 8:2 / /data/old rw - ext4 b rw\n3 1 8:3 / /data rw - xfs c rw\n",
                &["/", "/data"][..],
            ),
            // And one the older disk is reached by from another place.
            (
                "1 0 8:1 / / rw - ext4 a rw\n2 1 8:2 / /data rw - ext4 b rw\n3 2 8:3 / /data rw - xfs c rw\n4 1 8:2 / /elsewhere rw - ext4 b rw\n",
                &["/", "/data", "/elsewhere"],
            ),
            // An older mount moved under a newer one is there to be read.
            (
                "1 0 8:1 / / rw - ext4 a rw\n2 3 8:2 / /data/sub rw - ext4 b rw\n3 1 8:3 / /data rw - xfs c rw\n",
                &["/", "/data", "/data/sub"],
            ),
            // As is a root listed after what is on it.
            (
                "2 1 8:2 / /boot rw - ext4 b rw\n1 0 8:1 / / rw - ext4 a rw\n",
                &["/", "/boot"],
            ),
            // What is on a hidden mount is hidden with it.
            (
                "1 0 8:1 / / rw - ext4 a rw\n2 1 8:2 / /data rw - ext4 b rw\n4 2 8:4 / /data/in rw - ext4 d rw\n3 2 8:3 / /data rw - xfs c rw\n",
                &["/", "/data"],
            ),
            (
                "1 0 8:1 / / rw - ext4 a rw\n2 1 8:2 / /a\u{fffd} rw - ext4 b rw\n",
                &["/"],
            ),
        ];
        for (table, want) in cases {
            let mut found = parse_mounts(table, table, true);
            found.sort_by(|a, b| a.path.cmp(&b.path));
            let got: Vec<&str> = found.iter().map(|one| one.mountpoint.as_str()).collect();
            assert_eq!(got, want, "{table}");
        }
        // The same filesystem read-only over itself is read-only.
        let twice = "1 0 8:1 / / rw - ext4 a rw\n2 1 8:2 / /data rw - ext4 b rw\n3 2 8:2 / /data ro - ext4 b rw\n";
        let found = parse_mounts(twice, twice, true);
        let data = found.iter().find(|one| one.mountpoint == "/data");
        assert!(data.is_some_and(|one| one.read_only));
    }

    /// Readings from this host, held to what must be true anywhere.
    #[test]
    fn this_host_reads() {
        let mut got = read(Extras {
            per_cpu: true,
            pressure: true,
        });
        assert_eq!(got.pressure.is_empty(), got.left_out.contains(&NO_PRESSURE));
        got.left_out.retain(|why| *why != NO_PRESSURE);
        let idle = got.cpu.as_ref().and_then(|cpu| cpu.get(CpuMode::Idle));
        assert!(idle.is_some_and(|idle| idle > Duration::ZERO));
        assert_eq!(got.cpus.map(|n| n as usize), Some(got.per_cpu.len()));
        assert!(got.booted.is_some_and(|at| at < SystemTime::now()));
        assert!(got.load.is_some());
        assert!(got.memory.is_some_and(|m| m.used > 0 && m.free > 0));
        if got.left_out.is_empty() {
            assert_ne!(got.interfaces, []);
            let states: Vec<_> = got
                .processes
                .iter()
                .filter_map(|(state, _)| *state)
                .collect();
            assert_eq!(states, STATES);
            let mounts = mounts();
            let root = mounts.iter().find(|mount| mount.mountpoint == "/");
            let found = space(&root.expect("a root").path).expect("statvfs reads");
            assert!(found.used > 0);
        }
        assert!(space(Path::new("/no/such/place")).is_err());
    }
}
