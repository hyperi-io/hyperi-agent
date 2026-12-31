// Project:   hyperi-agent
// File:      crates/agent-linux/src/audit.rs
// Purpose:   Names the container each record of auditd's log came from
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Names the container each record of auditd's log came from.
//!
//! The kernel's record has no container, so the process it names is looked up while it runs, or
//! the one that started it where a short command is gone.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use agent_core::file_tail::{LineFacts, docker_fields, pod_fields};
use rustix::time::{ClockId, clock_gettime};
use serde_json::{Map, Value};
use time::OffsetDateTime;

type Fields = Map<String, Value>;

/// The process namespace of the host itself. In any other, the numbers auditd writes are of other
/// processes.
const HOST_PROCESSES: &str = "pid:[4026531836]";

/// The events kept for their later records, as those of two events can be mixed.
const EVENTS: usize = 64;
/// The containers whose names are kept.
const NAMES: usize = 1024;
/// How long until a container with no name is looked up again: the kubelet makes its link after
/// the container starts.
const LOOK_AGAIN: Duration = Duration::from_secs(10);
/// How many seconds the clocks of a record and a process may be apart.
const SLACK: f64 = 1.0;

/// Finds the container of an audit record.
#[derive(Debug)]
pub struct Containers {
    proc: PathBuf,
    /// Docker's folders of containers.
    docker: Vec<PathBuf>,
    /// The kubelet's links to each container's log, which have the container's ID in the name.
    links: PathBuf,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    /// The last events by their stamp, oldest first.
    events: VecDeque<(String, Option<Fields>)>,
    /// What each container is called, and when that was read.
    names: HashMap<String, (Instant, Fields)>,
}

/// What an audit record says of itself.
#[derive(Debug, PartialEq)]
struct Told<'a> {
    /// The time and number every record of one event has.
    stamp: &'a str,
    /// Seconds since 1970.
    time: f64,
    process: Option<u32>,
    parent: Option<u32>,
}

/// Where a process runs.
enum Runs {
    In(String),
    OnHost,
    /// It is gone, or its number is another's now.
    Gone,
}

impl Containers {
    /// The containers of this host. None where the agent sees other processes than auditd does.
    pub fn new() -> Option<Self> {
        let namespace = std::fs::read_link("/proc/self/ns/pid").ok()?;
        (namespace == Path::new(HOST_PROCESSES)).then(|| Self {
            proc: "/proc".into(),
            docker: vec![
                docker_root(Path::new("/etc/docker/daemon.json")).join("containers"),
                "/var/snap/docker/common/var-lib-docker/containers".into(),
            ],
            links: "/var/log/containers".into(),
            state: Mutex::default(),
        })
    }

    /// The container of the process `told` names, or of the one that started it.
    fn look(&self, told: &Told<'_>) -> Option<String> {
        for id in [told.process, told.parent].into_iter().flatten() {
            match self.runs(id, told.time) {
                Runs::In(container) => return Some(container),
                Runs::OnHost => return None,
                Runs::Gone => {}
            }
        }
        None
    }

    /// Where the process `id` runs, if it is one that ran at `time`.
    fn runs(&self, id: u32, time: f64) -> Runs {
        let process = self.proc.join(id.to_string());
        let read = |name| std::fs::read(process.join(name)).ok();
        // The start is read last, so a number used again in between is told by it.
        let (Some(cgroup), Some(stat)) = (read("cgroup"), read("stat")) else {
            return Runs::Gone;
        };
        if !ran_at(&String::from_utf8_lossy(&stat), time) {
            return Runs::Gone;
        }
        container_in(&String::from_utf8_lossy(&cgroup)).map_or(Runs::OnHost, Runs::In)
    }

    /// The container `id` as its own logs name it.
    fn named(&self, state: &mut State, id: &str) -> Fields {
        if let Some((at, fields)) = state.names.get(id)
            && (fields.len() > 1 || at.elapsed() < LOOK_AGAIN)
        {
            return fields.clone();
        }
        let docker = self.docker.iter().map(|folder| folder.join(id));
        let mut fields = docker
            .filter(|folder| folder.is_dir())
            .find_map(|folder| docker_fields(&folder.join(format!("{id}-json.log"))))
            .or_else(|| self.pod(id))
            .unwrap_or_default();
        fields.insert("container_id".to_owned(), id.into());
        if state.names.len() >= NAMES {
            state.names.clear();
        }
        let read = (Instant::now(), fields.clone());
        state.names.insert(id.to_owned(), read);
        fields
    }

    /// The pod that the container `id` is in.
    fn pod(&self, id: &str) -> Option<Fields> {
        let end = format!("-{id}.log");
        let mut links = std::fs::read_dir(&self.links).ok()?.filter_map(Result::ok);
        let link = links.find(|link| link.file_name().to_string_lossy().ends_with(&end))?;
        pod_fields(&std::fs::read_link(link.path()).ok()?)
    }
}

impl LineFacts for Containers {
    fn fields(&self, line: &str) -> Option<Fields> {
        let told = told(line)?;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut known = state.events.iter();
        if let Some((_, fields)) = known.find(|(stamp, _)| stamp == told.stamp) {
            return fields.clone();
        }
        // The records of an event that name no process come after the one that does.
        told.process?;
        let fields = self.look(&told).map(|id| self.named(&mut state, &id));
        if state.events.len() >= EVENTS {
            state.events.pop_front();
        }
        let event = (told.stamp.to_owned(), fields.clone());
        state.events.push_back(event);
        drop(state);
        fields
    }
}

/// Reads `line`, up to the first text that a process chose.
fn told(line: &str) -> Option<Told<'_>> {
    let (_, rest) = line.split_once("msg=audit(")?;
    let (stamp, rest) = rest.split_once(')')?;
    let time = stamp.split_once(':')?.0.parse().ok()?;
    let own = rest.split(['"', '\'']).next()?;
    let number = |name| {
        let mut words = own.split_ascii_whitespace();
        words.find_map(|word| word.strip_prefix(name)?.parse().ok())
    };
    Some(Told {
        stamp,
        time,
        process: number("pid="),
        parent: number("ppid="),
    })
}

/// Whether the process whose `/proc/<pid>/stat` is `text` had started by `time`.
fn ran_at(text: &str, time: f64) -> bool {
    // The name before the last `)` can hold anything. The start is the 20th word after it.
    let words = text.rsplit_once(')').map(|(_, words)| words);
    let start = words.and_then(|words| words.split_ascii_whitespace().nth(19));
    let Some(start) = start.and_then(|start| start.parse::<f64>().ok()) else {
        return false;
    };
    let age = since_boot() - start / ticks_a_second();
    let since = OffsetDateTime::now_utc() - OffsetDateTime::UNIX_EPOCH;
    age + SLACK >= since.as_seconds_f64() - time
}

fn since_boot() -> f64 {
    let now = clock_gettime(ClockId::Boottime);
    Duration::try_from(now).unwrap_or_default().as_secs_f64()
}

#[allow(clippy::cast_precision_loss, reason = "the kernel's is 100")]
fn ticks_a_second() -> f64 {
    rustix::param::clock_ticks_per_second() as f64
}

/// The container that a process with this `/proc/<pid>/cgroup` is in: the outermost, as whoever
/// is root in one can name what is inside it. A person's own cgroups are left out, as they can
/// give those any name.
fn container_in(cgroup: &str) -> Option<String> {
    let paths = cgroup.lines().filter_map(|line| line.splitn(3, ':').nth(2));
    let paths = paths.filter(|path| !path.starts_with("/user.slice"));
    let mut parts = paths.flat_map(|path| path.split('/'));
    parts.find_map(|part| {
        let name = part.strip_suffix(".scope").unwrap_or(part);
        let id = name.rsplit(['-', ':']).next()?;
        let is_id = id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        // Podman's and CRI-O's monitor runs on the host, in a cgroup named for its container.
        (is_id && !name.contains("conmon")).then(|| id.to_owned())
    })
}

/// Docker's data folder, as the settings at `path` have it.
fn docker_root(path: &Path) -> PathBuf {
    let settings = std::fs::read(path).ok();
    let settings: Option<Value> = settings.and_then(|text| serde_json::from_slice(&text).ok());
    let root = settings.as_ref().and_then(|all| all["data-root"].as_str());
    root.unwrap_or("/var/lib/docker").into()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use serde_json::json;

    use super::*;

    const WEB: &str = "4f1c0e5b9d7a2c3e8f6b1a0d5c4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e";
    const DNS: &str = "aa1c0e5b9d7a2c3e8f6b1a0d5c4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e";

    struct Fixture {
        dir: tempfile::TempDir,
        containers: Containers,
        now: f64,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let at = |name: &str| dir.path().join(name);
            let web = at("docker").join(WEB);
            std::fs::create_dir_all(&web).unwrap();
            let config = r#"{"Name": "/web", "Config": {"Image": "nginx:1.29"}}"#;
            std::fs::write(web.join("config.v2.json"), config).unwrap();
            // One that a group may change isn't trusted.
            for (path, mode) in [
                (at("docker"), 0o755),
                (web.clone(), 0o755),
                (web.join("config.v2.json"), 0o644),
            ] {
                let mode = std::fs::Permissions::from_mode(mode);
                std::fs::set_permissions(path, mode).unwrap();
            }
            std::fs::create_dir(at("links")).unwrap();
            let log = "/var/log/pods/kube-system_coredns-abc_0a1b/coredns/0.log";
            let link = format!("coredns-abc_kube-system_coredns-{DNS}.log");
            std::os::unix::fs::symlink(log, at("links").join(link)).unwrap();
            let containers = Containers {
                proc: at("proc"),
                docker: vec![at("docker")],
                links: at("links"),
                state: Mutex::default(),
            };
            let now = OffsetDateTime::now_utc() - OffsetDateTime::UNIX_EPOCH;
            Self {
                dir,
                containers,
                now: now.as_seconds_f64(),
            }
        }

        /// Starts the process `id`, 100 seconds old, in `cgroup`.
        fn start(&self, id: u32, cgroup: &str) {
            let process = self.dir.path().join(format!("proc/{id}"));
            std::fs::create_dir_all(&process).unwrap();
            let ticks = (since_boot() - 100.0) * ticks_a_second();
            let words = "0 ".repeat(18);
            let stat = format!("{id} (a) b) S {words}{ticks:.0} 0 0\n");
            std::fs::write(process.join("stat"), stat).unwrap();
            std::fs::write(process.join("cgroup"), cgroup).unwrap();
        }
    }

    #[test]
    fn each_record_of_an_event_has_the_container_of_its_process_or_that_ones_parent() {
        let me = Fixture::new();
        me.start(10, &format!("0::/system.slice/docker-{WEB}.scope\n"));
        me.start(11, "0::/system.slice/sshd.service\n");
        let pod = "0::/kubepods.slice/kubepods-pod0a1b.slice";
        me.start(12, &format!("{pod}/cri-containerd-{DNS}.scope\n"));
        let web = json!({ "container_id": WEB, "container": "web", "image": "nginx:1.29" });
        let dns = json!({
            "container_id": DNS, "namespace": "kube-system", "pod": "coredns-abc",
            "pod_uid": "0a1b", "container": "coredns", "restart": 0,
        });
        for (age, number, rest, want) in [
            (
                0.0,
                1,
                "arch=c000003e ppid=1 pid=10 comm=\"sh\"",
                Some(&web),
            ),
            // It names no process, and is of the same event.
            (0.0, 1, "argc=1 a0=\"sh\"", Some(&web)),
            (0.0, 2, "argc=1 a0=\"sh\"", None),
            (0.0, 3, "ppid=1 pid=11 comm=\"sshd\"", None),
            // One that is gone, by the process that started it.
            (0.0, 4, "ppid=10 pid=99 comm=\"id\"", Some(&web)),
            (0.0, 5, "ppid=98 pid=99 comm=\"id\"", None),
            (0.0, 6, "ppid=10 pid=11 comm=\"su\"", None),
            (0.0, 7, "ppid=1 pid=12 comm=\"coredns\"", Some(&dns)),
            // Its number was another's when the record was written.
            (200.0, 8, "ppid=1 pid=10 comm=\"sh\"", None),
            // A process picks its own name and arguments.
            (0.0, 9, "ppid=1 comm=\"x pid=10 \"", None),
            (0.0, 10, "msg='op=login pid=10 '", None),
        ] {
            let time = me.now - age;
            let line = format!("type=X msg=audit({time:.3}:{number}): {rest}");
            let got = me.containers.fields(&line).map(Value::Object);
            assert_eq!(got.as_ref(), want, "{number} {rest}");
        }
        assert_eq!(me.containers.fields("not an audit record"), None);
    }

    #[test]
    fn a_container_is_the_outermost_one_that_nobody_but_root_can_name() {
        for (cgroup, want) in [
            ("0::/system.slice/docker-ID.scope", true),
            ("0::/docker/ID", true),
            ("0::/docker/ID/system.slice/docker-INNER.scope", true),
            ("0::/machine.slice/libpod-ID.scope/container", true),
            ("0::/kubepods.slice/x.slice/crio-ID.scope", true),
            ("0::/system.slice/x:cri-containerd:ID", true),
            ("12:pids:/\n1:name=systemd:/kubepods/pod1/ID\n0::/", true),
            ("0::/machine.slice/libpod-conmon-ID.scope", false),
            ("0::/user.slice/user-1000.slice/docker-ID.scope", false),
            ("0::/system.slice/docker.service", false),
            ("0::/system.slice/docker-1D.scope", false),
            ("", false),
        ] {
            let got = container_in(&cgroup.replace("ID", WEB).replace("INNER", DNS));
            assert_eq!(got.as_deref(), want.then_some(WEB), "{cgroup}");
        }
    }

    #[test]
    fn dockers_folder_is_the_one_its_settings_name() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("daemon.json");
        assert_eq!(docker_root(&file), Path::new("/var/lib/docker"));
        std::fs::write(&file, r#"{"data-root": "/data/docker"}"#).unwrap();
        assert_eq!(docker_root(&file), Path::new("/data/docker"));
    }
}
