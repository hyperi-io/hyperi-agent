// Project:   hyperi-agent
// File:      crates/agent-linux/tests/services.rs
// Purpose:   The Linux catalogue services against a host held in memory
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The Linux catalogue services against a host held in memory: the files and units each service
//! reads are set up per test, so the three discovery steps run on any Unix. Windows joins paths
//! with `\`, which a Linux path never holds. The configs are condensed from what the Debian and
//! RHEL packages install, and not every service has been run against a real install.

#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_core::catalogue::Catalogue;
use agent_core::config::{
    DiscoverSection, FormatSection, ServiceOverride, ServiceSelection, SourceSection,
};
use agent_core::discover::{Installed, LogSource, Missing, Service, discover};
use agent_core::platform::Platform;
use agent_linux::LinuxPlatform;
use agent_linux::services::{FsHost, Host, Unread, catalogue, for_checks};

const NGINX: &str = include_str!("fixtures/nginx.conf");
const NGINX_SITE: &str = include_str!("fixtures/nginx-site.conf");
const APACHE2: &str = include_str!("fixtures/apache2.conf");
const APACHE2_ENVVARS: &str = include_str!("fixtures/apache2-envvars");
const APACHE2_SITE: &str = include_str!("fixtures/apache2-site.conf");
const HTTPD: &str = include_str!("fixtures/httpd.conf");
const PG_DEBIAN: &str = include_str!("fixtures/postgresql-debian.conf");
const PG_DEBIAN_LOGGING: &str = include_str!("fixtures/postgresql-debian-logging.conf");
const PG_RHEL: &str = include_str!("fixtures/postgresql-rhel.conf");
const MY_CNF: &str = include_str!("fixtures/my.cnf");
const MYSQLD_CNF: &str = include_str!("fixtures/mysqld.cnf");
const HAPROXY: &str = include_str!("fixtures/haproxy.cfg");
const SQUID: &str = include_str!("fixtures/squid.conf");
const SQUID_EXTRA: &str = include_str!("fixtures/squid-extra.conf");
const NAMED: &str = include_str!("fixtures/named.conf");
const NAMED_OPTIONS: &str = include_str!("fixtures/named.conf.options");
const POSTFIX: &str = include_str!("fixtures/main.cf");
const POSTFIX_FILE: &str = include_str!("fixtures/main-logfile.cf");
const DOVECOT: &str = include_str!("fixtures/dovecot.conf");
const DOVECOT_LOGGING: &str = include_str!("fixtures/dovecot-logging.conf");
const SLAPD_LDIF: &str = include_str!("fixtures/slapd-config.ldif");
const SLAPD_CONF: &str = include_str!("fixtures/slapd.conf");
const SMB: &str = include_str!("fixtures/smb.conf");
const SMB_JOURNAL: &str = include_str!("fixtures/smb-journal.conf");
const TOMCAT11_UNIT: &str = include_str!("fixtures/tomcat11.service");
const TOMCAT_UNIT: &str = include_str!("fixtures/tomcat.service");
const TOMCAT_CONF: &str = include_str!("fixtures/tomcat.conf");
const FPM_DEBIAN: &str = include_str!("fixtures/php-fpm-debian.conf");
const FPM_POOL_DEBIAN: &str = include_str!("fixtures/php-fpm-pool-debian.conf");
const FPM_RHEL: &str = include_str!("fixtures/php-fpm-rhel.conf");
const FPM_POOL_RHEL: &str = include_str!("fixtures/php-fpm-pool-rhel.conf");
const REDIS_DEBIAN: &str = include_str!("fixtures/redis-debian.conf");
const VALKEY_DEBIAN: &str = include_str!("fixtures/valkey-debian.conf");
const VALKEY_RHEL: &str = include_str!("fixtures/valkey-rhel.conf");
const EXIM_DEBIAN: &str = include_str!("fixtures/exim-debian.conf");
const EXIM_RHEL: &str = include_str!("fixtures/exim-rhel.conf");
const VSFTPD_DEBIAN: &str = include_str!("fixtures/vsftpd-debian.conf");
const VSFTPD_RHEL: &str = include_str!("fixtures/vsftpd-rhel.conf");
const RADIUS_DEBIAN: &str = include_str!("fixtures/radiusd-debian.conf");
const RADIUS_RHEL: &str = include_str!("fixtures/radiusd-rhel.conf");
const DSE_LDIF: &str = include_str!("fixtures/389-dse.ldif");
const KRB5_DEBIAN: &str = include_str!("fixtures/krb5-debian.conf");
const KRB5_RHEL: &str = include_str!("fixtures/krb5-rhel.conf");
const PROFTPD_DEBIAN: &str = include_str!("fixtures/proftpd-debian.conf");
const PROFTPD_RHEL: &str = include_str!("fixtures/proftpd-rhel.conf");
const LIGHTTPD_DEBIAN: &str = include_str!("fixtures/lighttpd-debian.conf");
const LIGHTTPD_RHEL: &str = include_str!("fixtures/lighttpd-rhel.conf");
const OPENVPN: &str = include_str!("fixtures/openvpn-server.conf");

const UNIT_DIR: &str = "/usr/lib/systemd/system";

/// A host in memory: a map of file paths to text, with a unit's file among them.
#[derive(Default, Clone)]
struct Fs {
    files: BTreeMap<String, String>,
    name: Option<String>,
    /// Each unit that is a link to another, by its name.
    links: BTreeMap<String, String>,
    /// The file or folder that fails the trust check.
    loose: Option<String>,
    /// Whether the unit folder can't be listed.
    is_unlisted: bool,
    /// A path that is closed to the agent.
    shut: Option<PathBuf>,
}

impl Fs {
    fn file(mut self, path: &str, text: &str) -> Self {
        self.files.insert(path.into(), text.into());
        self
    }

    fn named(mut self, name: &str) -> Self {
        self.name = Some(name.into());
        self
    }

    fn unit(self, name: &str, text: &str) -> Self {
        self.file(&format!("{UNIT_DIR}/{name}"), text)
    }

    /// The unit `name`, a link to the unit `of`.
    fn link(mut self, name: &str, of: &str) -> Self {
        let text = self.files[&format!("{UNIT_DIR}/{of}")].clone();
        self.links.insert(name.into(), of.into());
        self.unit(name, &text)
    }

    fn host(self) -> Arc<dyn Host> {
        Arc::new(self)
    }
}

impl Host for Fs {
    fn exists(&self, path: &Path) -> bool {
        let key = path.to_string_lossy();
        let folder = format!("{}/", key.trim_end_matches('/'));
        self.files.contains_key(key.as_ref()) || self.files.keys().any(|k| k.starts_with(&folder))
    }

    fn read_text(&self, path: &Path) -> Result<String, Unread> {
        if (self.loose.as_ref()).is_some_and(|loose| Path::new(loose) == path) {
            return Err(Unread::Untrusted("others can write it".to_owned()));
        }
        self.files
            .get(path.to_string_lossy().as_ref())
            .cloned()
            .ok_or_else(|| Unread::Failed("cannot be read".to_owned()))
    }

    fn trust_folder(&self, dir: &Path) -> Result<(), String> {
        let is_loose = (self.loose.as_ref()).is_some_and(|loose| dir.starts_with(loose));
        (!is_loose).ok_or_else(|| "others can write it".to_owned())
    }

    fn unseen(&self, path: &Path) -> Option<String> {
        let is_shut = self.shut.as_deref() == Some(path);
        is_shut.then(|| format!("{}: closed", path.display()))
    }

    fn list_dir(&self, path: &Path) -> Result<Vec<String>, String> {
        let folder = format!("{}/", path.to_string_lossy().trim_end_matches('/'));
        let names: BTreeSet<String> = self
            .files
            .keys()
            .filter_map(|k| k.strip_prefix(&folder))
            .filter_map(|rest| rest.split('/').next())
            .map(str::to_owned)
            .collect();
        if names.is_empty() {
            Err("cannot be listed".into())
        } else {
            Ok(names.into_iter().collect())
        }
    }

    fn var(&self, _name: &str) -> Option<String> {
        None
    }

    fn host_name(&self) -> Option<String> {
        self.name.clone()
    }

    fn unit_file(&self, name: &str) -> Option<PathBuf> {
        let path = format!("{UNIT_DIR}/{name}");
        self.files.contains_key(&path).then(|| PathBuf::from(path))
    }

    fn unit_names(&self, name: &str) -> Result<Vec<String>, String> {
        if self.is_unlisted {
            return Err(format!("{UNIT_DIR}: cannot be listed"));
        }
        let own = self.links.get(name).map_or(name, String::as_str);
        let links = self.links.iter().filter(|(_, of)| *of == own);
        let links = links.map(|(link, _)| link.clone());
        Ok(std::iter::once(own.to_owned()).chain(links).collect())
    }
}

fn built_in() -> Catalogue {
    Catalogue::built_in().unwrap()
}

/// Every built-in Linux service, as `host` has it.
fn all(host: &Arc<dyn Host>) -> Vec<Arc<dyn Service>> {
    catalogue(&built_in(), host).unwrap()
}

/// The built-in service `id`, as `host` has it.
fn svc(host: &Arc<dyn Host>, id: &str) -> Arc<dyn Service> {
    all(host).into_iter().find(|s| s.id() == id).unwrap()
}

/// PostgreSQL as the checks look for it on `host`.
fn checked_postgresql(host: &Arc<dyn Host>) -> Arc<dyn Service> {
    let mut services = for_checks(&built_in(), host).unwrap().into_iter();
    services.find(|s| s.id() == "postgresql").unwrap()
}

fn nginx(host: &Arc<dyn Host>) -> Arc<dyn Service> {
    svc(host, "nginx")
}

/// Runs the three steps by hand, returning the first step's error.
fn resolve(service: &dyn Service) -> Result<Vec<(Installed, PathBuf, Vec<LogSource>)>, String> {
    let mut found = Vec::new();
    for copy in service.installed()? {
        let config = service.config_of(&copy)?;
        let logs = service.logs_from(&copy, &config)?.sources;
        for log in logs
            .iter()
            .filter(|log| log.section.kind() != "windows_event_log")
        {
            let dataset = agent_core::tags::service(service.id(), &log.part);
            assert!(
                dataset.is_some(),
                "{} {} has no dataset",
                service.id(),
                log.part
            );
        }
        found.push((copy, config, logs));
    }
    Ok(found)
}

/// What each log reads: a file's patterns, or a journal's units.
fn shape(logs: &[LogSource]) -> Vec<(&str, Vec<String>)> {
    logs.iter()
        .map(|log| {
            let reads = match &log.section {
                SourceSection::File(file) => file.paths.clone(),
                SourceSection::Journald(journal) => journal.units.clone(),
                other => {
                    panic!("{} is a {} source", log.part, other.kind())
                }
            };
            (log.part.as_str(), reads)
        })
        .collect()
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// What the one copy of `service` reads, and the lines that name what it passed over.
fn logs_and_refused(service: &dyn Service) -> (Vec<LogSource>, Vec<String>) {
    let copies = service.installed().unwrap();
    assert_eq!(copies.len(), 1);
    let config = service.config_of(&copies[0]).unwrap();
    let logs = service.logs_from(&copies[0], &config).unwrap();
    let refused = [logs.refused, logs.refused_in_containers].concat();
    (logs.sources, refused)
}

/// What the one copy of `service` reads, with nothing passed over.
fn logs_of(service: &dyn Service) -> Vec<LogSource> {
    logs_beside(service, &[])
}

/// What the one copy of `service` reads, beside a line for each of `passed_over` that holds it.
fn logs_beside(service: &dyn Service, passed_over: &[&str]) -> Vec<LogSource> {
    let (logs, refused) = logs_and_refused(service);
    assert_eq!(refused.len(), passed_over.len(), "{refused:?}");
    for (line, needle) in refused.iter().zip(passed_over) {
        assert!(line.contains(needle), "{line}");
    }
    logs
}

const NO_FILE: &str = "an include matches no file";
/// A name the slow log takes from the host, which has none here.
const NO_HOST_NAME: &str = "slow log not read: base: host is not set";

/// Every Linux built-in, in catalogue order.
const LINUX_IDS: [&str; 46] = [
    "nginx",
    "apache",
    "postgresql",
    "mysql",
    "haproxy",
    "squid",
    "bind",
    "postfix",
    "dovecot",
    "openldap",
    "samba",
    "samba-ad",
    "tomcat",
    "php-fpm",
    "redis",
    "valkey",
    "exim",
    "vsftpd",
    "freeradius",
    "389-ds",
    "krb5-kdc",
    "proftpd",
    "lighttpd",
    "openvpn",
    "kubelet",
    "containerd",
    "cri-o",
    "etcd",
    "etcd-pods",
    "keepalived",
    "k3s",
    "rke2",
    "docker",
    "docker-snap",
    "coredns",
    "rancher",
    "kube-control-plane",
    "kube-proxy",
    "calico",
    "cilium",
    "flannel",
    "ingress-nginx",
    "traefik",
    "falco",
    "falco-pods",
    "tetragon",
];

#[test]
fn the_catalogue_has_every_linux_entry_in_order() {
    let services = all(&Fs::default().host());
    let ids: Vec<&str> = services.iter().map(|s| s.id()).collect();
    assert_eq!(ids, LINUX_IDS);
    let catalogue = built_in();
    let entries: Vec<&str> = catalogue
        .entries()
        .iter()
        .filter(|entry| entry.os == "linux")
        .map(|entry| entry.id.as_str())
        .collect();
    assert_eq!(entries, LINUX_IDS);
}

/// Each log's part and what it reads, as `shape` gives them.
type Shape<'a> = Vec<(&'a str, Vec<String>)>;

#[test]
fn node_services_read_their_journal_files_and_pod_logs() {
    let host = Fs::default()
        .unit("kubelet.service", "")
        .unit("k3s.service", "")
        .unit("rke2-server.service", "")
        .unit("docker.service", "")
        .unit("crio.service", "")
        .unit("etcd.service", "")
        .unit("keepalived.service", "")
        .unit("falco-kmod.service", "")
        .file("/var/log/tetragon/tetragon.log", "")
        .host();
    let pod_logs = |part: &'static str, globs: &[&str]| {
        let paths = globs.iter().map(|glob| format!("/var/log/pods/{glob}"));
        (part, paths.collect::<Vec<String>>())
    };
    let cases: Vec<(&str, Shape)> = vec![
        ("kubelet", vec![("journal", strings(&["kubelet.service"]))]),
        ("containerd", vec![]),
        (
            "k3s",
            vec![
                ("journal", strings(&["k3s.service"])),
                (
                    "containerd",
                    strings(&["/var/lib/rancher/k3s/agent/containerd/containerd.log"]),
                ),
            ],
        ),
        (
            "rke2",
            vec![
                ("journal", strings(&["rke2-server.service"])),
                (
                    "kubelet",
                    strings(&["/var/lib/rancher/rke2/agent/logs/kubelet.log"]),
                ),
                (
                    "containerd",
                    strings(&["/var/lib/rancher/rke2/agent/containerd/containerd.log"]),
                ),
            ],
        ),
        (
            "docker",
            vec![
                ("journal", strings(&["docker.service"])),
                (
                    "containers",
                    strings(&["/var/lib/docker/containers/*/*-json.log"]),
                ),
            ],
        ),
        (
            "coredns",
            vec![pod_logs("pods", &["kube-system_*coredns*_*/coredns/*.log"])],
        ),
        (
            "calico",
            vec![
                pod_logs(
                    "operator",
                    &["calico-system_calico-node-*_*/calico-node/*.log"],
                ),
                pod_logs(
                    "manifest",
                    &["kube-system_calico-node-*_*/calico-node/*.log"],
                ),
                pod_logs(
                    "canal",
                    &[
                        "kube-system_canal-*_*/calico-node/*.log",
                        "kube-system_rke2-canal-*_*/calico-node/*.log",
                    ],
                ),
            ],
        ),
        (
            "cilium",
            vec![
                pod_logs("agent", &["kube-system_cilium-*_*/cilium-agent/*.log"]),
                pod_logs(
                    "operator",
                    &["kube-system_cilium-operator-*_*/cilium-operator/*.log"],
                ),
            ],
        ),
        ("cri-o", vec![("journal", strings(&["crio.service"]))]),
        ("etcd", vec![("journal", strings(&["etcd.service"]))]),
        (
            "keepalived",
            vec![("journal", strings(&["keepalived.service"]))],
        ),
        (
            "flannel",
            vec![pod_logs(
                "pods",
                &[
                    "kube-flannel_kube-flannel-ds-*_*/kube-flannel/*.log",
                    "kube-system_kube-flannel-ds-*_*/kube-flannel/*.log",
                    "kube-system_canal-*_*/kube-flannel/*.log",
                    "kube-system_rke2-canal-*_*/kube-flannel/*.log",
                ],
            )],
        ),
        (
            "ingress-nginx",
            vec![pod_logs(
                "controller",
                &[
                    "ingress-nginx_ingress-nginx-controller-*_*/controller/*.log",
                    "kube-system_rke2-ingress-nginx-controller-*_*/rke2-ingress-nginx-controller/*.log",
                ],
            )],
        ),
        (
            "kube-control-plane",
            vec![
                pod_logs(
                    "apiserver",
                    &["kube-system_kube-apiserver-*_*/kube-apiserver/*.log"],
                ),
                pod_logs(
                    "controller-manager",
                    &["kube-system_kube-controller-manager-*_*/kube-controller-manager/*.log"],
                ),
                pod_logs(
                    "scheduler",
                    &["kube-system_kube-scheduler-*_*/kube-scheduler/*.log"],
                ),
            ],
        ),
        (
            "etcd-pods",
            vec![pod_logs("pods", &["kube-system_etcd-*_*/etcd/*.log"])],
        ),
        (
            "kube-proxy",
            vec![pod_logs(
                "pods",
                &["kube-system_kube-proxy-*_*/kube-proxy/*.log"],
            )],
        ),
        (
            "rancher",
            vec![pod_logs(
                "pods",
                &["cattle-system_rancher-*_*/rancher/*.log"],
            )],
        ),
        (
            "traefik",
            vec![pod_logs(
                "pods",
                &[
                    "kube-system_traefik-*_*/traefik/*.log",
                    "kube-system_rke2-traefik-*_*/rke2-traefik/*.log",
                ],
            )],
        ),
        ("falco", vec![("journal", strings(&["falco-kmod.service"]))]),
        (
            "falco-pods",
            vec![pod_logs("pods", &["falco_falco-*_*/falco/*.log"])],
        ),
        (
            "tetragon",
            vec![("events", strings(&["/var/log/tetragon/tetragon.log"]))],
        ),
    ];
    for (id, want) in cases {
        let service = svc(&host, id);
        if want.is_empty() {
            let why = resolve(service.as_ref()).unwrap_err();
            assert!(why.contains("containerd.service"), "{id}: {why}");
            continue;
        }
        let logs = logs_of(service.as_ref());
        assert_eq!(shape(&logs), want, "{id}");
        for log in &logs {
            if let SourceSection::File(file) = &log.section {
                let pods = file.paths.iter().any(|p| p.starts_with("/var/log/pods/"));
                let docker = file.paths.iter().any(|p| p.ends_with("-json.log"));
                let want_format = if pods {
                    FormatSection::Cri
                } else if docker {
                    FormatSection::DockerJson
                } else {
                    FormatSection::Plain
                };
                assert_eq!(file.format, want_format, "{id} {}", log.part);
            }
        }
    }
}

/// The log files of real pods, as the kubelet names them: `<namespace>_<pod>_<uid>/<container>`.
#[test]
fn each_pod_log_pattern_matches_the_folders_a_kubelet_makes() {
    const UID: &str = "3f1b8c1e-5d0a-4b7e-9c55-0d8f6a2b7c11";
    let pods = [
        (
            "coredns",
            "pods",
            "kube-system_coredns-6799fbcd5-x2lqv",
            "coredns",
        ),
        (
            "coredns",
            "pods",
            "kube-system_rke2-coredns-rke2-coredns-84b9cb946c-r8b2j",
            "coredns",
        ),
        (
            "calico",
            "operator",
            "calico-system_calico-node-7jgxs",
            "calico-node",
        ),
        (
            "calico",
            "manifest",
            "kube-system_calico-node-k9d4c",
            "calico-node",
        ),
        ("calico", "canal", "kube-system_canal-pq5rt", "calico-node"),
        (
            "calico",
            "canal",
            "kube-system_rke2-canal-zw8mm",
            "calico-node",
        ),
        (
            "cilium",
            "agent",
            "kube-system_cilium-4hrvn",
            "cilium-agent",
        ),
        (
            "cilium",
            "operator",
            "kube-system_cilium-operator-5d9b8f7c6-abcde",
            "cilium-operator",
        ),
        (
            "flannel",
            "pods",
            "kube-flannel_kube-flannel-ds-t6k2p",
            "kube-flannel",
        ),
        ("flannel", "pods", "kube-system_canal-pq5rt", "kube-flannel"),
        (
            "flannel",
            "pods",
            "kube-system_rke2-canal-zw8mm",
            "kube-flannel",
        ),
        (
            "ingress-nginx",
            "controller",
            "ingress-nginx_ingress-nginx-controller-7d4db76476-2kq9f",
            "controller",
        ),
        (
            "ingress-nginx",
            "controller",
            "kube-system_rke2-ingress-nginx-controller-lm4nd",
            "rke2-ingress-nginx-controller",
        ),
        (
            "kube-control-plane",
            "apiserver",
            "kube-system_kube-apiserver-cp1.example",
            "kube-apiserver",
        ),
        (
            "kube-control-plane",
            "controller-manager",
            "kube-system_kube-controller-manager-cp1",
            "kube-controller-manager",
        ),
        (
            "kube-control-plane",
            "scheduler",
            "kube-system_kube-scheduler-cp1",
            "kube-scheduler",
        ),
        ("etcd-pods", "pods", "kube-system_etcd-cp1", "etcd"),
        ("falco-pods", "pods", "falco_falco-8kq2x", "falco"),
        (
            "kube-proxy",
            "pods",
            "kube-system_kube-proxy-9xq2z",
            "kube-proxy",
        ),
        (
            "rancher",
            "pods",
            "cattle-system_rancher-6b8c5f6d9b-7r2vh",
            "rancher",
        ),
        (
            "traefik",
            "pods",
            "kube-system_traefik-f4564c4f4-9mfq8",
            "traefik",
        ),
        (
            "traefik",
            "pods",
            "kube-system_rke2-traefik-hq7ld",
            "rke2-traefik",
        ),
    ];
    let path = |pod: &str, container: &str| format!("/var/log/pods/{pod}_{UID}/{container}/0.log");
    // A container of a pod read for its other one, and pods no service names.
    let others = [
        path("kube-system_calico-node-k9d4c", "install-cni"),
        path(
            "kube-system_metrics-server-67c658944b-q8xnl",
            "metrics-server",
        ),
        path("default_coredns-6799fbcd5-x2lqv", "coredns"),
    ];
    let units = [
        "kubelet.service",
        "k3s.service",
        "k3s-agent.service",
        "rke2-server.service",
        "rke2-agent.service",
    ];
    for unit in units {
        let files = pods
            .iter()
            .map(|(_, _, pod, container)| path(pod, container));
        let fs = files
            .chain(others.clone())
            .fold(Fs::default().unit(unit, ""), |fs, file| fs.file(&file, ""));
        let host = fs.host();
        let mut read: Vec<(&str, String, String)> = Vec::new();
        for id in pods.iter().map(|(id, ..)| *id).collect::<BTreeSet<&str>>() {
            for log in logs_of(svc(&host, id).as_ref()) {
                let SourceSection::File(file) = &log.section else {
                    panic!("{id} {} is no file", log.part)
                };
                for glob in &file.paths {
                    let found = agent_core::catalogue::conf::expand(host.as_ref(), Path::new(glob));
                    let shown = found.iter().map(|path| path.display().to_string());
                    read.extend(shown.map(|path| (id, log.part.clone(), path)));
                }
            }
        }
        let mut want: Vec<(&str, String, String)> = pods
            .iter()
            .map(|(id, part, pod, container)| (*id, (*part).to_owned(), path(pod, container)))
            .collect();
        read.sort();
        want.sort();
        assert_eq!(read, want, "{unit}");
    }
}

#[test]
fn the_api_server_audit_log_is_read_where_its_flag_or_rke2_puts_it() {
    const MANIFEST: &str = "/etc/kubernetes/manifests/kube-apiserver.yaml";
    let manifest = |command: &[&str]| {
        let items: Vec<String> = command.iter().map(|c| format!("    - {c}")).collect();
        format!(
            "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: kube-apiserver\n    command:\n{}\n",
            items.join("\n")
        )
    };
    let audit = "/var/log/kubernetes/audit/audit.log";
    let cases: Vec<(&str, Fs, &str, Option<&str>)> = vec![
        (
            "kubeadm with the flag",
            Fs::default().unit("kubelet.service", "").file(
                MANIFEST,
                &manifest(&[
                    "kube-apiserver",
                    "--etcd-cafile=/etc/kubernetes/pki/etcd/ca.crt",
                    &format!("--audit-log-path={audit}"),
                ]),
            ),
            "kube-control-plane",
            Some(audit),
        ),
        (
            "kubeadm without it",
            Fs::default()
                .unit("kubelet.service", "")
                .file(MANIFEST, &manifest(&["kube-apiserver", "--audit-log-path=-"])),
            "kube-control-plane",
            None,
        ),
        (
            "a binary path is not a log",
            Fs::default()
                .unit("kubelet.service", "")
                .file(MANIFEST, &manifest(&["/usr/local/bin/kube-apiserver"])),
            "kube-control-plane",
            None,
        ),
        (
            "a manifest that isn't YAML",
            Fs::default()
                .unit("kubelet.service", "")
                .file(MANIFEST, "command: [kube-apiserver"),
            "kube-control-plane",
            None,
        ),
        (
            "a worker node",
            Fs::default().unit("kubelet.service", ""),
            "kube-control-plane",
            None,
        ),
        (
            "k3s with the arg",
            Fs::default().unit("k3s.service", "").file(
                "/etc/rancher/k3s/config.yaml",
                "kube-apiserver-arg:\n  - audit-policy-file=/etc/rancher/k3s/audit.yaml\n  - audit-log-path=/var/lib/rancher/k3s/server/logs/audit.log\n",
            ),
            "k3s",
            Some("/var/lib/rancher/k3s/server/logs/audit.log"),
        ),
        (
            "k3s with a drop-in that replaces the arg",
            Fs::default()
                .unit("k3s.service", "")
                .file(
                    "/etc/rancher/k3s/config.yaml",
                    "kube-apiserver-arg: [audit-log-path=/old/audit.log]\n",
                )
                .file(
                    "/etc/rancher/k3s/config.yaml.d/10-audit.yaml",
                    "kube-apiserver-arg: [audit-log-path=/new/audit.log]\n",
                )
                .file("/etc/rancher/k3s/config.yaml.d/notes.txt", "kube-apiserver-arg: []"),
            "k3s",
            Some("/new/audit.log"),
        ),
        (
            "k3s with a drop-in that empties the arg",
            Fs::default()
                .unit("k3s.service", "")
                .file(
                    "/etc/rancher/k3s/config.yaml",
                    "kube-apiserver-arg: [audit-log-path=/old/audit.log]\n",
                )
                .file(
                    "/etc/rancher/k3s/config.yaml.d/10-audit.yaml",
                    "kube-apiserver-arg: []\n",
                ),
            "k3s",
            None,
        ),
        (
            "k3s with a drop-in that adds the arg",
            Fs::default()
                .unit("k3s.service", "")
                .file(
                    "/etc/rancher/k3s/config.yaml",
                    "kube-apiserver-arg: [audit-log-path=/old/audit.log]\n",
                )
                .file(
                    "/etc/rancher/k3s/config.yaml.d/10-more.yml",
                    "kube-apiserver-arg+: [v=2]\n",
                ),
            "k3s",
            Some("/old/audit.log"),
        ),
        (
            "an rke2 server with only a drop-in",
            Fs::default()
                .unit("rke2-server.service", "")
                .file(
                    "/etc/rancher/rke2/config.yaml.d/data.yaml",
                    "data-dir: /data/rke2\n",
                )
                .file("/data/rke2/server/token", ""),
            "rke2",
            Some("/data/rke2/server/logs/audit.log"),
        ),
        (
            "an rke2 server",
            Fs::default()
                .unit("rke2-server.service", "")
                .file("/var/lib/rancher/rke2/server/token", ""),
            "rke2",
            Some("/var/lib/rancher/rke2/server/logs/audit.log"),
        ),
        (
            "an rke2 agent",
            Fs::default().unit("rke2-agent.service", ""),
            "rke2",
            None,
        ),
        (
            "an rke2 server with its own data-dir",
            Fs::default()
                .unit("rke2-server.service", "")
                .file("/etc/rancher/rke2/config.yaml", "data-dir: /data/rke2\n")
                .file("/data/rke2/server/token", ""),
            "rke2",
            Some("/data/rke2/server/logs/audit.log"),
        ),
    ];
    for (case, fs, id, want) in cases {
        let passed_over: &[&str] = match case {
            "a manifest that isn't YAML" => &["is not valid YAML"],
            _ => &[],
        };
        let logs = logs_beside(svc(&fs.host(), id).as_ref(), passed_over);
        if id == "kube-control-plane" {
            assert!(
                logs.iter().any(|log| log.part == "apiserver"),
                "{case}: the pod logs are kept"
            );
        }
        let got: Vec<String> = shape(&logs)
            .into_iter()
            .filter(|(part, _)| *part == "audit")
            .flat_map(|(_, paths)| paths)
            .collect();
        assert_eq!(got, want.map_or_default(|w| vec![w.to_owned()]), "{case}");
    }
}

#[test]
fn rke2_also_reads_an_audit_log_its_arguments_put_elsewhere() {
    let default = "/var/lib/rancher/rke2/server/logs/audit.log";
    let cases = [
        (
            "[v=2, audit-log-path=/var/log/rke2/audit.log, audit-log-maxage=30]",
            vec![default, "/var/log/rke2/audit.log"],
        ),
        (
            "[--audit-log-path=/var/log/rke2/audit.log]",
            vec![default, "/var/log/rke2/audit.log"],
        ),
        (
            "[audit-log-path=/var/lib/rancher/rke2/server/logs/audit.log]",
            vec![default],
        ),
        (
            "[audit-log-path=/a/server/logs/audit.log]",
            vec!["/a/server/logs/audit.log", default],
        ),
        ("[v=2, audit-log-maxage=30]", vec![default]),
    ];
    for (args, want) in cases {
        let fs = Fs::default()
            .unit("rke2-server.service", "")
            .file(
                "/etc/rancher/rke2/config.yaml",
                &format!("kube-apiserver-arg: {args}\n"),
            )
            .file("/var/lib/rancher/rke2/server/token", "");
        let mut got: Vec<String> = shape(&logs_of(svc(&fs.host(), "rke2").as_ref()))
            .into_iter()
            .filter(|(part, _)| *part == "audit")
            .flat_map(|(_, paths)| paths)
            .collect();
        got.sort();
        assert_eq!(got, want, "{args}");
    }
}

#[test]
fn docker_reads_its_containers_under_the_data_root_daemon_json_names() {
    let cases = [
        ("docker", None, "/var/lib/docker"),
        (
            "docker",
            Some(r#"{"data-root": "/srv/docker", "log-driver": "json-file"}"#),
            "/srv/docker",
        ),
        (
            "docker-snap",
            None,
            "/var/snap/docker/common/var-lib-docker",
        ),
        (
            "docker-snap",
            Some(r#"{"data-root": "/var/snap/docker/common/big"}"#),
            "/var/snap/docker/common/big",
        ),
    ];
    for (id, daemon, root) in cases {
        let (unit, config) = if id == "docker" {
            ("docker.service", "/etc/docker/daemon.json")
        } else {
            (
                "snap.docker.dockerd.service",
                "/var/snap/docker/current/config/daemon.json",
            )
        };
        let mut fs = Fs::default().unit(unit, "");
        if let Some(text) = daemon {
            fs = fs.file(config, text);
        }
        let logs = logs_of(svc(&fs.host(), id).as_ref());
        let want = vec![
            ("journal", strings(&[unit])),
            (
                "containers",
                vec![format!("{root}/containers/*/*-json.log")],
            ),
        ];
        assert_eq!(shape(&logs), want, "{id} {daemon:?}");
    }
}

#[test]
fn a_service_is_not_installed_without_its_unit_or_config_and_the_reason_names_both() {
    let kubernetes: &[&str] = &["kubelet.service", "k3s.service", "rke2-agent.service"];
    let rows: [(&str, &[&str]); 46] = [
        ("nginx", &["nginx.service", "/etc/nginx/nginx.conf"]),
        ("apache", &["apache2.service", "/etc/httpd/conf/httpd.conf"]),
        ("postgresql", &["/etc/postgresql", "postgresql*.service"]),
        ("mysql", &["mysql.service", "mariadb.service"]),
        ("haproxy", &["haproxy.service", "/etc/haproxy/haproxy.cfg"]),
        ("squid", &["squid.service", "/etc/squid/squid.conf"]),
        ("bind", &["named.service", "/etc/bind/named.conf"]),
        ("postfix", &["postfix.service", "/etc/postfix/main.cf"]),
        ("dovecot", &["dovecot.service", "/etc/dovecot/dovecot.conf"]),
        ("openldap", &["slapd.service", "/etc/ldap/slapd.conf"]),
        ("samba", &["smbd.service", "smb.service"]),
        ("samba-ad", &["samba-ad-dc.service", "samba.service"]),
        ("tomcat", &["tomcat11.service", "tomcat.service"]),
        ("php-fpm", &["php-fpm.service", "/etc/php-fpm.d"]),
        ("redis", &["redis-server.service", "/etc/redis/redis.conf"]),
        ("valkey", &["valkey.service", "/etc/valkey/valkey.conf"]),
        ("exim", &["exim4.service", "/etc/exim/exim.conf"]),
        ("vsftpd", &["vsftpd.service", "/etc/vsftpd.conf"]),
        (
            "freeradius",
            &["radiusd.service", "/etc/raddb/radiusd.conf"],
        ),
        ("389-ds", &["/etc/dirsrv/slapd-*/dse.ldif"]),
        ("krb5-kdc", &["krb5-kdc.service", "krb5kdc.service"]),
        ("proftpd", &["proftpd.service", "/etc/proftpd.conf"]),
        (
            "lighttpd",
            &["lighttpd.service", "/etc/lighttpd/lighttpd.conf"],
        ),
        ("openvpn", &["/etc/openvpn/*.conf", "/etc/openvpn/*/*.conf"]),
        ("kubelet", &["kubelet.service"]),
        ("containerd", &["containerd.service"]),
        ("cri-o", &["crio.service"]),
        ("etcd", &["etcd.service"]),
        ("etcd-pods", kubernetes),
        ("keepalived", &["keepalived.service"]),
        ("k3s", &["k3s.service", "k3s-agent.service"]),
        ("rke2", &["rke2-server.service", "rke2-agent.service"]),
        ("docker", &["docker.service"]),
        ("docker-snap", &["snap.docker.dockerd.service"]),
        ("coredns", kubernetes),
        ("rancher", kubernetes),
        ("kube-control-plane", kubernetes),
        ("kube-proxy", kubernetes),
        ("calico", kubernetes),
        ("cilium", kubernetes),
        ("flannel", kubernetes),
        ("ingress-nginx", kubernetes),
        ("traefik", kubernetes),
        ("falco", &["falco-modern-bpf.service", "falco-bpf.service"]),
        ("falco-pods", kubernetes),
        ("tetragon", &["tetragon.service", "tetragon.log"]),
    ];
    // PHP's command line alone is not PHP-FPM, nor is a Kerberos client's config a KDC.
    let empty = Fs::default()
        .file("/etc/php.ini", "")
        .file("/etc/php.d/20-curl.ini", "")
        .file("/etc/php/8.4/cli/php.ini", "")
        .file("/etc/krb5.conf", KRB5_RHEL)
        .host();
    let listed: Vec<&str> = rows.iter().map(|(id, _)| *id).collect();
    let mut sorted = listed.clone();
    sorted.sort_unstable();
    let mut wanted = LINUX_IDS.to_vec();
    wanted.sort_unstable();
    assert_eq!(sorted, wanted, "a row for every Linux service");
    for (id, needles) in rows {
        let none = svc(&empty, id).installed().unwrap_err();
        assert!(none.is_sure, "{id}: {none:?}");
        let why = none.why;
        for needle in needles {
            assert!(why.contains(needle), "{id}: `{needle}` not in: {why}");
        }
    }
}

#[test]
fn a_config_that_sends_a_log_nowhere_says_so() {
    let off = |conf: &str| conf.replace("xferlog_enable=YES", "xferlog_enable=NO");
    for (id, path, conf) in [
        (
            "openvpn",
            "/etc/openvpn/server/server.conf",
            OPENVPN.to_owned(),
        ),
        ("vsftpd", "/etc/vsftpd.conf", off(VSFTPD_DEBIAN)),
        ("vsftpd", "/etc/vsftpd/vsftpd.conf", off(VSFTPD_RHEL)),
    ] {
        let host = Fs::default().file(path, &conf).host();
        let service = svc(&host, id);
        let copies = service.installed().unwrap();
        let config = service.config_of(&copies[0]).unwrap();
        let why = service.logs_from(&copies[0], &config).unwrap_err().why;
        assert!(why.contains("log"), "{id} {path}: {why}");
    }
}

#[test]
fn a_postgresql_folder_that_cannot_be_listed_never_says_that_there_is_none() {
    for folder in [
        "/etc/postgresql",
        "/etc/postgresql/16",
        "/run/systemd/generator",
    ] {
        // A file in the folder's place can't be listed either.
        let host = Fs::default().file(folder, "").host();
        let none = svc(&host, "postgresql").installed().unwrap_err();
        assert!(!none.is_sure, "{folder}: {none:?}");
        assert_eq!(none.why, format!("{folder}: cannot be listed"));
    }
    let config = "/etc/postgresql/16/main/postgresql.conf";
    let mut fs = Fs::default().file("/etc/postgresql/16/main/environment", "");
    fs.shut = Some(config.into());
    let none = svc(&fs.host(), "postgresql").installed().unwrap_err();
    assert_eq!(
        (none.why, none.is_sure),
        (format!("{config}: closed"), false)
    );

    let host = Fs::default().file("/etc/postgresql/README", "").host();
    let none = svc(&host, "postgresql").installed().unwrap_err();
    assert!(none.is_sure, "{none:?}");
}

#[test]
fn a_client_only_config_does_not_make_a_server_installed() {
    let mysql = Fs::default().file("/etc/mysql/my.cnf", MY_CNF).host();
    assert!(svc(&mysql, "mysql").installed().is_err());
    let samba = Fs::default().file("/etc/samba/smb.conf", SMB).host();
    assert!(svc(&samba, "samba").installed().is_err());
}

#[test]
fn nginx_follows_includes_and_routes_each_target() {
    let host = Fs::default()
        .unit(
            "nginx.service",
            "[Service]\nExecStart=/usr/sbin/nginx -g 'daemon on;'\n",
        )
        .file("/etc/nginx/nginx.conf", NGINX)
        .file("/etc/nginx/sites-enabled/default", NGINX_SITE)
        .host();
    let found = resolve(nginx(&host).as_ref()).unwrap();
    assert_eq!(found[0].1, Path::new("/etc/nginx/nginx.conf"));
    assert!(
        found[0].0.detail.contains("nginx.service"),
        "{:?}",
        found[0].0
    );
    assert_eq!(
        shape(&found[0].2),
        [
            ("error", strings(&["/var/log/nginx/error.log"])),
            (
                "access",
                strings(&["/var/log/nginx/access.log", "/var/log/nginx/site-*.log"])
            ),
            ("journal", strings(&["nginx.service"])),
        ]
    );
}

#[test]
fn nginx_takes_the_config_its_unit_names_and_says_when_it_is_missing() {
    let unit = "[Service]\nExecStart=/usr/sbin/nginx -c /srv/n/nginx.conf\n";
    let host = Fs::default()
        .unit("nginx.service", unit)
        .file("/etc/nginx/nginx.conf", NGINX)
        .file("/srv/n/nginx.conf", "error_log /srv/n/e.log;\n")
        .host();
    let logs = logs_of(nginx(&host).as_ref());
    assert_eq!(
        shape(&logs),
        [
            ("error", strings(&["/srv/n/e.log"])),
            ("access", strings(&["/var/log/nginx/access.log"])),
        ]
    );

    let host = Fs::default()
        .unit("nginx.service", unit)
        .file("/etc/nginx/nginx.conf", NGINX)
        .host();
    let why = resolve(nginx(&host).as_ref()).unwrap_err();
    assert!(
        why.contains("names /srv/n/nginx.conf, which does not exist"),
        "{why}"
    );
}

#[test]
fn nginx_with_nothing_readable_names_why_for_each_target() {
    let conf = "error_log stderr;\nhttp {\n  access_log logs/a.log;\n  access_log syslog:server=10.0.0.1;\n  access_log off;\n}\n";
    let host = Fs::default().file("/etc/nginx/nginx.conf", conf).host();
    let why = resolve(nginx(&host).as_ref()).unwrap_err();
    for needle in [
        "error_log `stderr` goes to the journal, but no systemd unit",
        "access_log `logs/a.log` is relative to nginx's prefix",
        "access_log `syslog:server=10.0.0.1` goes to a syslog server",
    ] {
        assert!(why.contains(needle), "{needle}: {why}");
    }
    let host = Fs::default()
        .file("/etc/nginx/nginx.conf", "worker_processes 1;\n")
        .host();
    assert_eq!(
        shape(&logs_of(nginx(&host).as_ref())),
        [
            ("error", strings(&["/var/log/nginx/error.log"])),
            ("access", strings(&["/var/log/nginx/access.log"])),
        ]
    );
    // A server with no log of its own writes to the default, whatever another block sets.
    let (error, access) = ("/var/log/nginx/error.log", "/var/log/nginx/access.log");
    let api = "server { error_log /srv/api-error.log; access_log /srv/api.log; }";
    for (conf, errors, accesses) in [
        (
            format!("http {{ server {{ location /up {{ access_log off; }} }} {api} }}\n"),
            vec!["/srv/api-error.log", error],
            vec!["/srv/api.log", access],
        ),
        (
            format!("error_log /srv/e.log;\nhttp {{ access_log off; {api} }}\n"),
            vec!["/srv/e.log", "/srv/api-error.log"],
            vec!["/srv/api.log"],
        ),
    ] {
        let host = Fs::default().file("/etc/nginx/nginx.conf", &conf).host();
        assert_eq!(
            shape(&logs_of(nginx(&host).as_ref())),
            [("error", strings(&errors)), ("access", strings(&accesses))],
            "{conf}"
        );
    }
    let host = Fs::default()
        .file("/etc/nginx/nginx.conf", "http {\n")
        .host();
    let why = resolve(nginx(&host).as_ref()).unwrap_err();
    assert!(why.contains("no matching `}`"), "{why}");
}

#[test]
fn apache_fills_debians_log_dir_from_envvars_and_skips_a_piped_log() {
    let host = Fs::default()
        .unit("apache2.service", "")
        .file("/etc/apache2/apache2.conf", APACHE2)
        .file("/etc/apache2/envvars", APACHE2_ENVVARS)
        .file("/etc/apache2/sites-enabled/example.conf", APACHE2_SITE)
        .host();
    let logs = logs_beside(
        svc(&host, "apache").as_ref(),
        &["is piped to a program", NO_FILE],
    );
    assert_eq!(
        shape(&logs),
        [
            (
                "error",
                strings(&[
                    "/var/log/apache2/error.log",
                    "/var/log/apache2/example-error.log"
                ])
            ),
            (
                "access",
                strings(&[
                    "/var/log/apache2/example-access.log",
                    "/var/log/apache2/other_vhosts_access.log"
                ])
            ),
        ]
    );
}

#[test]
fn apache_reads_relative_logs_against_server_root_on_rhel() {
    let host = Fs::default()
        .unit("httpd.service", "")
        .file("/etc/httpd/conf/httpd.conf", HTTPD)
        .file("/etc/httpd/conf.modules.d/00-base.conf", "")
        .file("/etc/httpd/conf.d/vhost.conf", "ErrorLog syslog:local3\n")
        .file("/etc/httpd/logs/error_log", "")
        .host();
    let logs = logs_of(svc(&host, "apache").as_ref());
    assert_eq!(
        shape(&logs),
        [
            ("access", strings(&["/etc/httpd/logs/access_log"])),
            ("error", strings(&["/etc/httpd/logs/error_log"])),
            ("journal", strings(&["httpd.service"])),
        ]
    );
}

#[test]
fn apache_reads_suses_httpd_conf() {
    let conf = "ServerRoot /etc/apache2\nErrorLog /var/log/apache2/error_log\nCustomLog /var/log/apache2/access_log combined\n";
    let host = Fs::default()
        .unit("apache2.service", "")
        .file("/etc/apache2/httpd.conf", conf)
        .host();
    let logs = logs_of(svc(&host, "apache").as_ref());
    assert_eq!(
        shape(&logs),
        [
            ("error", strings(&["/var/log/apache2/error_log"])),
            ("access", strings(&["/var/log/apache2/access_log"])),
        ]
    );
}

#[test]
fn apache_reports_a_log_with_an_unset_variable_and_a_missing_server_root() {
    let conf = "ErrorLog ${NOPE}/e.log\nCustomLog logs/a.log combined\n";
    let host = Fs::default().file("/etc/apache2/apache2.conf", conf).host();
    let why = resolve(svc(&host, "apache").as_ref()).unwrap_err();
    assert!(
        why.contains("names a variable the config does not set"),
        "{why}"
    );
    assert!(
        why.contains("is relative and none of /etc/apache2, /etc has its folder"),
        "{why}"
    );
}

#[test]
fn postgresql_debian_clusters_are_each_a_source_with_collector_or_journal() {
    let host = Fs::default()
        .unit("postgresql@.service", "")
        .file("/etc/postgresql/16/main/postgresql.conf", PG_DEBIAN)
        .file(
            "/etc/postgresql/16/main/conf.d/logging.conf",
            PG_DEBIAN_LOGGING,
        )
        .file(
            "/etc/postgresql/16/replica/postgresql.conf",
            "log_destination = 'syslog'\n",
        )
        .host();
    let found = resolve(svc(&host, "postgresql").as_ref()).unwrap();
    let instances: Vec<Option<&str>> = found.iter().map(|f| f.0.instance.as_deref()).collect();
    assert_eq!(instances, [Some("16-main"), Some("16-replica")]);
    assert_eq!(
        shape(&found[0].2),
        [
            ("stderr", strings(&["/var/log/pg/postgresql-*-*-*.log"])),
            ("csvlog", strings(&["/var/log/pg/postgresql-*-*-*.csv"])),
        ]
    );
    let SourceSection::File(csv) = &found[0].2[1].section else {
        panic!("csvlog is a file")
    };
    assert!(
        csv.multiline
            .as_ref()
            .is_some_and(|m| m.start.starts_with(r"^\d{4}-")),
        "a csv record can span lines"
    );
    assert_eq!(
        shape(&found[1].2),
        [("journal", strings(&["postgresql@16-replica.service"]))]
    );
}

#[test]
fn postgresql_debian_with_no_collector_reads_the_file_pg_ctlcluster_writes() {
    let host = Fs::default()
        .unit("postgresql@.service", "")
        .file(
            "/etc/postgresql/16/main/postgresql.conf",
            "logging_collector = off\n",
        )
        .file(
            "/etc/postgresql/16/syslogged/postgresql.conf",
            "logging_collector = off\nlog_destination = 'syslog'\n",
        )
        .host();
    let found = resolve(svc(&host, "postgresql").as_ref()).unwrap();
    assert_eq!(
        shape(&found[0].2),
        [
            ("journal", strings(&["postgresql@16-main.service"])),
            (
                "stderr",
                strings(&["/var/log/postgresql/postgresql-16-main.log"])
            ),
        ]
    );
    assert_eq!(
        shape(&found[1].2),
        [("journal", strings(&["postgresql@16-syslogged.service"]))]
    );
}

#[test]
fn postgresql_filename_with_a_variable_for_a_whole_folder_is_passed_over() {
    let conf =
        "logging_collector = on\nlog_directory = '/var/log/pg'\nlog_filename = '%Y/pg.log'\n";
    let host = Fs::default()
        .file("/etc/postgresql/16/main/postgresql.conf", conf)
        .host();
    let why = resolve(svc(&host, "postgresql").as_ref()).unwrap_err();
    assert!(why.contains("a variable for a whole path segment"), "{why}");
}

#[test]
fn postgresql_with_no_unit_is_found_by_its_data_folder_for_the_checks_alone() {
    let (main, named) = (
        "/etc/postgresql/postgresql.conf",
        "/etc/postgresql18/postgresql.conf",
    );
    let (own, older) = ("/var/lib/postgresql/18/data", "/var/lib/postgresql/17/data");
    let (own_conf, older_conf) = (
        format!("{own}/postgresql.conf"),
        format!("{older}/postgresql.conf"),
    );
    let conf = "logging_collector = on\n";
    // (the configs there are, with a second data folder or not, the config of each copy).
    for (configs, has_older, expected) in [
        (vec![main, &own_conf], false, vec![Some(main)]),
        (vec![main], false, vec![Some(main)]),
        (vec![main, named], false, vec![Some(named)]),
        (
            vec![main, named, &older_conf],
            true,
            vec![Some(older_conf.as_str()), Some(named)],
        ),
        (vec![&own_conf], false, vec![Some(own_conf.as_str())]),
        (vec![], false, vec![None]),
        (
            vec![main, &own_conf, &older_conf],
            true,
            vec![Some(older_conf.as_str()), Some(main)],
        ),
        (vec![main, &own_conf], true, vec![None, Some(main)]),
    ] {
        let mut files = Fs::default()
            .file(&format!("{own}/PG_VERSION"), "18\n")
            .file("/var/lib/postgresql/16/backups/notes", "");
        if has_older {
            files = files.file(&format!("{older}/PG_VERSION"), "17\n");
        }
        for config in &configs {
            files = files.file(config, conf);
        }
        let host = files.host();
        let service = checked_postgresql(&host);
        let copies = service.installed().unwrap();
        let given: Vec<_> = (copies.iter())
            .map(|copy| service.config_of(copy).ok())
            .collect();
        let expected: Vec<_> = expected
            .iter()
            .map(|path| path.map(PathBuf::from))
            .collect();
        assert_eq!(given, expected, "{configs:?}");
        assert_eq!(
            svc(&host, "postgresql").installed().unwrap_err(),
            Missing::sure("no cluster under /etc/postgresql and no postgresql*.service unit")
        );
    }
    // Of two data folders, the shared config is for the one it names.
    let host = Fs::default()
        .file(&format!("{own}/PG_VERSION"), "18\n")
        .file(&format!("{older}/PG_VERSION"), "17\n")
        .file(main, &format!("data_directory = '{older}'\n"))
        .host();
    let service = checked_postgresql(&host);
    let copies = service.installed().unwrap();
    assert_eq!(service.config_of(&copies[0]), Ok(PathBuf::from(main)));
    assert!(service.config_of(&copies[1]).is_err());
}

#[test]
fn postgresql_rhel_finds_the_config_through_the_units_pgdata() {
    let unit = "[Service]\nEnvironment=PGDATA=/var/lib/pgsql/16/data/\nExecStart=/usr/pgsql-16/bin/postgres -D ${PGDATA}\n";
    let host = Fs::default()
        .unit("postgresql-16.service", unit)
        .file("/var/lib/pgsql/16/data/postgresql.conf", PG_RHEL)
        .host();
    let found = resolve(svc(&host, "postgresql").as_ref()).unwrap();
    assert_eq!(found[0].0.instance.as_deref(), Some("postgresql-16"));
    assert_eq!(
        found[0].1,
        Path::new("/var/lib/pgsql/16/data/postgresql.conf")
    );
    assert_eq!(
        shape(&found[0].2),
        [(
            "jsonlog",
            strings(&["/var/lib/pgsql/16/data/log/postgresql-*.json"])
        )]
    );

    // The server takes `-D` over a `PGDATA` it finds set.
    let moved = "[Service]\nEnvironment=PGDATA=/old\nExecStart=/usr/bin/postgres -D /data/pg\n";
    let host = Fs::default()
        .unit("postgresql.service", moved)
        .file("/old/postgresql.conf", PG_RHEL)
        .file("/data/pg/postgresql.conf", PG_RHEL)
        .host();
    let found = resolve(svc(&host, "postgresql").as_ref()).unwrap();
    assert_eq!(found[0].1, Path::new("/data/pg/postgresql.conf"));

    // A folder in the drop-in's place fails the read, as a file only root may open does.
    let drop_in = |unit: &str| format!("/etc/systemd/system/{unit}.service.d/x.conf");
    let host = Fs::default()
        .unit("postgresql-16.service", unit)
        .file("/var/lib/pgsql/16/data/postgresql.conf", PG_RHEL)
        .file(&format!("{}/y", drop_in("postgresql-16")), "")
        .host();
    let service = svc(&host, "postgresql");
    let copy = service.installed().unwrap().remove(0);
    let config = service.config_of(&copy).unwrap();
    let logs = service.logs_from(&copy, &config).unwrap();
    assert!(
        logs.refused[0].contains(&drop_in("postgresql-16")),
        "{:?}",
        logs.refused
    );
    // It may name another data folder, so the checks have no config.
    let why = checked_postgresql(&host).config_of(&copy).unwrap_err();
    assert!(why.contains(&drop_in("postgresql-16")), "{why}");

    // An environment file wins over the unit's own setting.
    for (line, set, expected) in [
        ("/etc/sysconfig/pg", Some("PGDATA='/real'\n"), Some("/real")),
        ("-/etc/sysconfig/pg", Some("# PGDATA=/x\n"), Some("/old")),
        ("-/etc/sysconfig/pg", None, Some("/old")),
        ("/etc/sysconfig/pg", None, None),
        ("-/etc/sysconfig/*", None, None),
        ("-/etc/sysconfig/%p", None, None),
        // The quote closes on a later line, so the middle one sets nothing.
        (
            "/etc/sysconfig/pg",
            Some("NOTE='a\nPGDATA=/real\nb'\n"),
            None,
        ),
    ] {
        let unit = format!(
            "[Service]\nEnvironmentFile={line}\nEnvironment=PGDATA=/old\nExecStart=/usr/bin/postgres -D ${{PGDATA}}\n"
        );
        let host = Fs::default()
            .unit("postgresql.service", &unit)
            .file("/old/postgresql.conf", PG_RHEL)
            .file("/real/postgresql.conf", PG_RHEL);
        let host = match set {
            Some(set) => host.file("/etc/sysconfig/pg", set),
            None => host,
        };
        let host = host.host();
        let service = checked_postgresql(&host);
        let copy = service.installed().unwrap().remove(0);
        let config = service.config_of(&copy).ok();
        let expected = expected.map(|dir| Path::new(dir).join("postgresql.conf"));
        assert_eq!(config, expected, "{line} {set:?}");
    }

    // (what the command has after its program, the environment file, the folder for the checks,
    // the folder for the logs).
    let split = "NOTE='a\nPGDATA=/real\nb'\n";
    for (args, set, for_checks, for_logs) in [
        ("", split, None, Some("/old")),
        ("", "NOTE='a\nb'\nPGDATA=/real\n", None, Some("/real")),
        (" -D /real", split, Some("/real"), Some("/real")),
        ("", "PGDATA=/real\n", Some("/real"), Some("/real")),
        (" -c config_file=/etc/pg.conf", "", None, None),
        (" --config-file=/etc/pg.conf -D /real", "", None, None),
        (" $OPTS -D /real", "OPTS=-c config_file=/x\n", None, None),
        (" '-cconfig_file=/etc/pg.conf'", "", None, None),
        (" -o--config-file=/etc/pg.conf", "", None, None),
        (" --options=--config-file=/etc/pg.conf", "", None, None),
        (" -Fcconfig_file=/etc/pg.conf", "", None, None),
        (
            " -D /real ${OPT}=/etc/pg.conf",
            "OPT=--config-file\n",
            None,
            None,
        ),
        // Names inside a value set nothing.
        (
            " -D /real -c cluster_name=config_file=/x",
            "",
            Some("/real"),
            Some("/real"),
        ),
        // Nothing gives the server this one.
        (
            " -D /real",
            "NOTE=config_file=/x\n",
            Some("/real"),
            Some("/real"),
        ),
        (" -iD /real", "", Some("/real"), Some("/real")),
        (" -iD/real", "", Some("/real"), Some("/real")),
        (" -D ${UNSET}", "", None, None),
        (" -D/real", "", Some("/real"), Some("/real")),
        (" --pgdata=/real", "", Some("/real"), Some("/real")),
        (" --pgdata /real", "", Some("/real"), Some("/real")),
        (" -D /old -D /real", "", Some("/real"), Some("/real")),
        (" -D real", "", None, None),
        (
            " -D /srv/config-file=a",
            "",
            Some("/srv/config-file=a"),
            Some("/srv/config-file=a"),
        ),
    ] {
        let unit = format!(
            "[Service]\nEnvironmentFile=/etc/sysconfig/pg\nEnvironment=PGDATA=/old\nExecStart=/usr/bin/postgres{args}\n"
        );
        let host = Fs::default()
            .unit("postgresql.service", &unit)
            .file("/etc/sysconfig/pg", set)
            .file("/old/postgresql.conf", PG_RHEL)
            .file("/real/postgresql.conf", PG_RHEL)
            .file("/srv/config-file=a/postgresql.conf", PG_RHEL)
            .host();
        let copy = svc(&host, "postgresql").installed().unwrap().remove(0);
        for (service, expected) in [
            (checked_postgresql(&host), for_checks),
            (svc(&host, "postgresql"), for_logs),
        ] {
            let expected = expected.map(|dir| Path::new(dir).join("postgresql.conf"));
            assert_eq!(service.config_of(&copy).ok(), expected, "{args} {set:?}");
        }
    }

    // A drop-in counts in each folder systemd has, and one in the first hides its namesake.
    let unit = "[Service]\nEnvironment=PGDATA=/old\nExecStart=/usr/bin/postgres -D ${PGDATA}\n";
    let set = |folder: &str| format!("[Service]\nEnvironment=PGDATA={folder}\n");
    // One for every unit whose name starts the same way counts after the unit's own.
    for (drop_ins, expected) in [
        (&["postgresql-.service"][..], "/a"),
        (&["service", "postgresql-.service"], "/b"),
        (
            &["service", "postgresql-.service", "postgresql-16.service"],
            "/c",
        ),
        (&["service"], "/a"),
    ] {
        let conf = format!("{expected}/postgresql.conf");
        let mut host = Fs::default()
            .unit("postgresql-16.service", unit)
            .file(&conf, PG_RHEL);
        for (folder, data) in drop_ins.iter().zip(["/a", "/b", "/c"]) {
            let path = format!("/usr/lib/systemd/system/{folder}.d/x.conf");
            host = host.file(&path, &set(data));
        }
        let service = checked_postgresql(&host.host());
        let copy = service.installed().unwrap().remove(0);
        assert_eq!(service.config_of(&copy), Ok(conf.into()), "{drop_ins:?}");
    }
    for (drop_ins, expected) in [
        (&["run"][..], "/run-pg"),
        (&["run", "usr/lib"], "/run-pg"),
        (&["usr/lib"], "/usr/lib-pg"),
        (&["usr/lib", "etc"], "/etc-pg"),
    ] {
        let conf = format!("{expected}/postgresql.conf");
        let mut host = Fs::default()
            .unit("postgresql.service", unit)
            .file(&conf, PG_RHEL);
        for folder in drop_ins {
            let path = format!("/{folder}/systemd/system/postgresql.service.d/x.conf");
            host = host.file(&path, &set(&format!("/{folder}-pg")));
        }
        let service = checked_postgresql(&host.host());
        let copy = service.installed().unwrap().remove(0);
        assert_eq!(service.config_of(&copy), Ok(conf.into()), "{drop_ins:?}");
    }

    let unit_pg = unit;
    // nginx's config may be the one the file that isn't there names, so only logs are found.
    let unit = "[Service]\nEnvironment=CONF=/srv/old.conf\nEnvironmentFile=/etc/sysconfig/nginx\n\
                ExecStart=/usr/sbin/nginx -c ${CONF}\n";
    let host = Fs::default()
        .unit("nginx.service", unit)
        .file("/srv/old.conf", "http {}\n")
        .host();
    let mut checked = for_checks(&built_in(), &host).unwrap().into_iter();
    let checked = checked.find(|service| service.id() == "nginx").unwrap();
    let copy = nginx(&host).installed().unwrap().remove(0);
    assert_eq!(nginx(&host).config_of(&copy), Ok("/srv/old.conf".into()));
    let why = checked.config_of(&copy).unwrap_err();
    assert!(why.contains("/etc/sysconfig/nginx"), "{why}");

    // One that isn't trusted counts for a config it may name alone.
    let unit = |config: &str| {
        format!(
            "[Service]\nEnvironment=CONF=/srv/old.conf\nEnvironmentFile=/etc/sysconfig/nginx\n\
             ExecStart=/usr/sbin/nginx -c {config}\n"
        )
    };
    for (config, is_found) in [("/srv/old.conf", true), ("${CONF}", false)] {
        let mut host = Fs::default()
            .unit("nginx.service", &unit(config))
            .file("/srv/old.conf", "http {}\n")
            .file("/etc/sysconfig/nginx", "X=1\n");
        host.loose = Some("/etc/sysconfig/nginx".to_owned());
        let host = host.host();
        let copy = nginx(&host).installed().unwrap().remove(0);
        let mut checked = for_checks(&built_in(), &host).unwrap().into_iter();
        let checked = checked.find(|service| service.id() == "nginx").unwrap();
        assert_eq!(checked.config_of(&copy).is_ok(), is_found, "{config}");
    }

    // A unit's drop-ins can be under any of its names.
    let real = "[Service]\nExecStart=\nExecStart=/usr/sbin/nginx -c /srv/real.conf\n";
    for of in ["web", "nginx", "another"] {
        let host = Fs::default()
            .unit("web.service", "[Service]\nExecStart=/usr/sbin/nginx\n")
            .link("nginx.service", "web.service")
            .link("another.service", "web.service")
            .file("/etc/nginx/nginx.conf", "http {}\n")
            .file("/srv/real.conf", "http {}\n")
            .file(&drop_in(of), real)
            .host();
        let copy = nginx(&host).installed().unwrap().remove(0);
        let config = nginx(&host).config_of(&copy);
        assert_eq!(config, Ok("/srv/real.conf".into()), "{of}");
    }

    // A name that can't be looked for may have a drop-in, so a check gives no answer.
    let mut host = Fs::default()
        .unit("nginx.service", "[Service]\nExecStart=/usr/sbin/nginx\n")
        .file("/etc/nginx/nginx.conf", "http {}\n");
    host.is_unlisted = true;
    let host = host.host();
    let mut checked = for_checks(&built_in(), &host).unwrap().into_iter();
    let checked = checked.find(|service| service.id() == "nginx").unwrap();
    let copy = nginx(&host).installed().unwrap().remove(0);
    assert!(nginx(&host).config_of(&copy).is_ok());
    let why = checked.config_of(&copy).unwrap_err();
    assert!(why.contains(UNIT_DIR), "{why}");

    // Nor is one a drop-in that can't be read may have changed.
    let host = Fs::default()
        .unit("nginx.service", "[Service]\nExecStart=/usr/sbin/nginx\n")
        .file("/etc/nginx/nginx.conf", "http {}\n")
        .file(&format!("{}/y", drop_in("nginx")), "")
        .host();
    let mut checked = for_checks(&built_in(), &host).unwrap().into_iter();
    let checked = checked.find(|service| service.id() == "nginx").unwrap();
    let copy = nginx(&host).installed().unwrap().remove(0);
    assert!(nginx(&host).config_of(&copy).is_ok());
    let why = checked.config_of(&copy).unwrap_err();
    assert!(why.contains(&drop_in("nginx")), "{why}");

    // With too many environment files none counts, as the last may put the first one's right.
    let more = |n: usize| format!("EnvironmentFile=/etc/sysconfig/pg{n}\n");
    let unit = format!("{unit_pg}{}", (0..65).map(more).collect::<String>());
    let mut host = Fs::default()
        .unit("postgresql.service", &unit)
        .file("/old/postgresql.conf", PG_RHEL)
        .file("/real/postgresql.conf", PG_RHEL);
    for n in 0..65 {
        let set = if n == 0 { "PGDATA=/real\n" } else { "X=1\n" };
        host = host.file(&format!("/etc/sysconfig/pg{n}"), set);
    }
    let host = host.host();
    let logs = resolve(svc(&host, "postgresql").as_ref()).unwrap();
    assert_eq!(logs[0].1, Path::new("/old/postgresql.conf"));

    let host = Fs::default()
        .unit("postgresql.service", "[Service]\nExecStart=/bin/true\n")
        .file(&format!("{}/y", drop_in("postgresql")), "")
        .host();
    let why = resolve(svc(&host, "postgresql").as_ref()).unwrap_err();
    assert!(why.contains("sets no PGDATA"), "{why}");
    assert!(why.contains(&drop_in("postgresql")), "{why}");

    // The unit systemd makes for a service that ships only an init script.
    let made = "/run/systemd/generator.late/postgresql-9.6.service";
    let host = Fs::default().file(made, "").host();
    let copies = svc(&host, "postgresql").installed().unwrap();
    assert_eq!(copies[0].instance.as_deref(), Some("postgresql-9.6"));
}

#[test]
fn postgresql_on_opensuse_is_checked_in_the_data_folder_its_start_script_uses() {
    let unit = "[Service]\nEnvironmentFile=-/etc/sysconfig/postgresql\nExecStart=/usr/share/postgresql/postgresql-script start\n";
    // (its settings file, the data folder)
    for (settings, data) in [
        (None, "/var/lib/pgsql/data"),
        (
            Some("#POSTGRES_DATADIR=/no\nPOSTGRES_DATADIR=\"~postgres/data\"\n"),
            "/var/lib/pgsql/data",
        ),
        (Some("POSTGRES_DATADIR=\"\"\n"), "/var/lib/pgsql/data"),
        (Some("POSTGRES_DATADIR='/srv/pg'\n"), "/srv/pg"),
    ] {
        let conf = format!("{data}/postgresql.conf");
        let mut host = Fs::default()
            .unit("postgresql.service", unit)
            .file(&conf, PG_RHEL);
        if let Some(settings) = settings {
            host = host.file("/etc/sysconfig/postgresql", settings);
        }
        let host = host.host();
        let service = checked_postgresql(&host);
        let copies = service.installed().unwrap();
        assert_eq!(service.config_of(&copies[0]), Ok(PathBuf::from(conf)));
        let no_folder = "unit postgresql.service sets no PGDATA and starts postgres with no -D";
        let for_logs = svc(&host, "postgresql").config_of(&copies[0]);
        assert_eq!(for_logs.unwrap_err(), no_folder);
    }
    // A folder there is one that can't be read as a file.
    let host = Fs::default()
        .unit("postgresql.service", unit)
        .file("/etc/sysconfig/postgresql/x", "")
        .host();
    let service = checked_postgresql(&host);
    let copies = service.installed().unwrap();
    let why = service.config_of(&copies[0]).unwrap_err();
    assert!(
        why.contains("/etc/sysconfig/postgresql: cannot be read"),
        "{why}"
    );
}

/// The checks are told that its config doesn't say what TLS is used, and log discovery isn't.
#[test]
fn postgresql_started_with_tls_options_is_told_apart() {
    // `postmaster.opts` as the server writes it, with `more` after its usual arguments.
    let opts = |program: &str, usual: &[&str], more: &[&str]| {
        let args = usual.iter().chain(more).map(|arg| format!(" \"{arg}\""));
        format!("{program}{}\n", args.collect::<String>())
    };
    let stopped = Fs::default()
        .unit(
            "postgresql.service",
            "[Service]\nExecStart=/usr/bin/postgres -D /real\n",
        )
        .file("/real/postgresql.conf", PG_RHEL);
    let rhel = |more: &[&str]| {
        let written = opts("/usr/bin/postgres", &["-D", "/real"], more);
        (stopped.clone()).file("/real/postmaster.opts", &written)
    };
    let debian = |more: &[&str]| {
        let data = "/var/lib/postgresql/16/main";
        let written = opts("/usr/lib/postgresql/16/bin/postgres", &["-D", data], more);
        Fs::default()
            .file("/etc/postgresql/16/main/postgresql.conf", PG_DEBIAN)
            .file("/etc/postgresql/16/main/conf.d/none.conf", "")
            .file(&format!("{data}/postmaster.opts"), &written)
    };
    let alpine = |more: &[&str]| {
        let data = "/var/lib/postgresql/18/data";
        let named = format!("--data-directory={data}");
        let usual = ["-D", "/etc/postgresql", &named];
        let written = opts("/usr/libexec/postgresql18/postgres", &usual, more);
        Fs::default()
            .file(&format!("{data}/PG_VERSION"), "18\n")
            .file(&format!("{data}/postmaster.opts"), &written)
            .file("/etc/postgresql18/postgresql.conf", PG_RHEL)
    };
    // Its unit names the data folder, and its config doesn't.
    let apart = Fs::default()
        .unit(
            "postgresql.service",
            "[Service]\nExecStart=/usr/bin/postgres -D /real --data-directory=/data\n",
        )
        .file("/real/postgresql.conf", PG_RHEL)
        .file(
            "/data/postmaster.opts",
            &opts("/usr/bin/postgres", &["-D", "/real"], &["-c", "ssl=off"]),
        );
    let bare = (stopped.clone()).file("/real/postmaster.opts", "/usr/bin/postgres\n");
    let own = "config_file=/etc/postgresql/16/main/postgresql.conf";
    // What a standby asks of its primary is not what it offers.
    let standby = "primary_conninfo=host=a ssl_min_protocol_version=TLSv1.2";
    let oldest = "ssl_min_protocol_version=TLSv1";
    for (host, given) in [
        (stopped.clone(), None),
        (bare, None),
        (apart, Some("ssl")),
        // The checks of the config tell of the include that isn't there.
        (
            rhel(&[]).file("/real/postgresql.conf", "ssl = on\ninclude 'gone.conf'\n"),
            None,
        ),
        (rhel(&[]), None),
        (rhel(&["-c", "shared_buffers=1GB", "-p", "5432"]), None),
        (rhel(&["-c", "event_source=ssl"]), None),
        (rhel(&["-c", "ssl_audit.level=1"]), None),
        (rhel(&["-c", "cluster_name=ssl=on"]), None),
        (rhel(&["-c", standby]), None),
        (rhel(&["-k", "-l"]), None),
        (rhel(&["-c", "ssl=off"]), Some("ssl")),
        (rhel(&["--ssl-ciphers=A"]), Some("ssl_ciphers")),
        (rhel(&["-cSSL_groups=A"]), Some("ssl_groups")),
        (rhel(&["-Fcssl_ciphers=A"]), Some("ssl_ciphers")),
        (rhel(&["-l"]), Some("ssl")),
        (rhel(&["-Fl"]), Some("ssl")),
        (rhel(&["--config-file=/other.conf"]), Some("config_file")),
        (debian(&["-c", own]), None),
        (
            debian(&["-c", own, "-c", "ssl_ciphers=A"]),
            Some("ssl_ciphers"),
        ),
        (
            debian(&["-c", "config_file=/srv/pg.conf"]),
            Some("config_file"),
        ),
        (alpine(&[]), None),
        (alpine(&["-c", oldest]), Some("ssl_min_protocol_version")),
    ] {
        let host = host.host();
        let service = checked_postgresql(&host);
        let copy = service.installed().unwrap().remove(0);
        let config = service.config_of(&copy).unwrap();
        let told = given.map(|name| format!("it started with {name}"));
        assert_eq!(service.overridden(&copy, &config, None), told);
        let for_logs = svc(&host, "postgresql");
        assert_eq!(for_logs.overridden(&copy, &config, None), None);
    }

    let more = [
        "-p",
        "5433",
        "-d",
        "1",
        "-iF",
        "-S",
        "4096",
        "--ssl-ecdh-curve=A",
    ];
    let host = rhel(&[&["-c", "ssl=off"][..], &more].concat()).host();
    let service = checked_postgresql(&host);
    let copy = service.installed().unwrap().remove(0);
    let config = service.config_of(&copy).unwrap();
    for (setting, is_given) in [
        ("ssl", true),
        ("port", true),
        ("Log_Connections", true),
        ("ssl_groups", true),
        ("fsync", true),
        ("listen_addresses", true),
        ("work_mem", true),
        ("shared_buffers", false),
        ("ssl_ciphers", false),
    ] {
        let told = service.overridden(&copy, &config, Some(setting));
        assert_eq!(told.is_some(), is_given, "{setting}: {told:?}");
    }

    let half = (stopped.file("/real/postmaster.opts", "/usr/bin/postgres \"-c\" \"ss")).host();
    let service = checked_postgresql(&half);
    let copy = service.installed().unwrap().remove(0);
    let told = service.overridden(&copy, Path::new("/real/postgresql.conf"), None);
    assert_eq!(told.as_deref(), Some("/real/postmaster.opts is cut short"));
}

#[test]
fn postgresql_settings_from_alter_system_replace_the_config_files() {
    let auto = "# Do not edit this file manually!\nlogging_collector = 'on'\nlog_directory = '/srv/pg'\nlog_filename = 'pg.log'\n";
    let unit = "[Service]\nEnvironment=PGDATA=/var/lib/pgsql/data\n";
    // (the config, the file ALTER SYSTEM writes)
    let hosts = [
        Fs::default()
            .file("/etc/postgresql/16/main/postgresql.conf", PG_DEBIAN)
            .file("/etc/postgresql/16/main/conf.d/none.conf", "")
            .file("/var/lib/postgresql/16/main/postgresql.auto.conf", auto),
        Fs::default()
            .unit("postgresql.service", unit)
            .file(
                "/var/lib/pgsql/data/postgresql.conf",
                "logging_collector = off\n",
            )
            .file("/var/lib/pgsql/data/postgresql.auto.conf", auto),
    ];
    for host in hosts {
        let logs = logs_of(svc(&host.host(), "postgresql").as_ref());
        assert_eq!(shape(&logs), [("stderr", strings(&["/srv/pg/pg.log"]))]);
    }
}

#[test]
fn postgresql_reads_a_file_each_time_it_is_included() {
    let conf = "logging_collector = on\nlog_filename = 'pg.log'\ninclude 'dir.conf'\nlog_directory = '/srv/b'\ninclude 'dir.conf'\n";
    let host = Fs::default()
        .file("/etc/postgresql/16/main/postgresql.conf", conf)
        .file(
            "/etc/postgresql/16/main/dir.conf",
            "log_directory = '/srv/a'\n",
        )
        .host();
    let logs = logs_of(svc(&host, "postgresql").as_ref());
    assert_eq!(shape(&logs), [("stderr", strings(&["/srv/a/pg.log"]))]);
}

#[test]
fn postgresql_csvlog_without_a_collector_is_passed_over() {
    let conf = "log_destination = 'csvlog'\nlogging_collector = off\n";
    let host = Fs::default()
        .file("/etc/postgresql/16/main/postgresql.conf", conf)
        .host();
    let why = resolve(svc(&host, "postgresql").as_ref()).unwrap_err();
    assert!(
        why.contains("csvlog is written only with logging_collector on"),
        "{why}"
    );
}

#[test]
fn mysql_follows_includedir_and_names_what_it_cannot_resolve() {
    let host = Fs::default()
        .unit("mysql.service", "")
        .file("/etc/mysql/my.cnf", MY_CNF)
        .file("/etc/mysql/mysql.conf.d/mysqld.cnf", MYSQLD_CNF)
        .file(
            // Read after mysqld.cnf, so its value would win.
            "/etc/mysql/mysql.conf.d/zz-client.cnf",
            "[client]\nlog_error = /not/this\n",
        )
        .host();
    let logs = logs_beside(svc(&host, "mysql").as_ref(), &[NO_HOST_NAME]);
    assert_eq!(
        shape(&logs),
        [
            ("error", strings(&["/var/log/mysql/error.log"])),
            ("general", strings(&["/var/log/mysql/general.log"])),
        ]
    );

    let conf = "[mariadb]\ngeneral_log\nlog_output = TABLE\n";
    let host = Fs::default()
        .unit("mariadb.service", "")
        .file("/etc/my.cnf", conf)
        .host();
    let logs = logs_of(svc(&host, "mysql").as_ref());
    assert_eq!(shape(&logs), [("journal", strings(&["mariadb.service"]))]);
}

#[test]
fn a_log_the_daemon_writes_once_is_read_where_its_last_setting_puts_it() {
    // (service, unit, config file, its text, each part and file found)
    let cases = [
        (
            "mysql",
            "mysql.service",
            "/etc/my.cnf",
            "[mysqld]\nlog_error = /old/e.log\ngeneral_log = 1\ngeneral_log_file = /old/g.log\nslow_query_log = 1\nslow_query_log_file = /old/s.log\n[server]\nlog_error = /new/e.log\ngeneral_log_file = /new/g.log\nslow_query_log_file = /new/s.log\n",
            vec![
                ("error", "/new/e.log"),
                ("general", "/new/g.log"),
                ("slow", "/new/s.log"),
            ],
        ),
        (
            "squid",
            "squid.service",
            "/etc/squid/squid.conf",
            "access_log /a.log\ncache_log /old/c.log\ncache_log /new/c.log\n",
            vec![("access", "/a.log"), ("cache", "/new/c.log")],
        ),
        (
            "samba",
            "smbd.service",
            "/etc/samba/smb.conf",
            "[global]\nlog file = /old/log.%m\nlog file = /new/log.%m\n",
            vec![("log", "/new/log.*")],
        ),
        (
            "dovecot",
            "dovecot.service",
            "/etc/dovecot/dovecot.conf",
            "log_path = /old/d.log\nlog_path = /new/d.log # main\ninfo_log_path = \"/new/i.log\" # info\n",
            vec![("log", "/new/d.log"), ("log", "/new/i.log")],
        ),
    ];
    for (id, unit, path, conf, want) in cases {
        let host = Fs::default().unit(unit, "").file(path, conf).host();
        let logs = logs_of(svc(&host, id).as_ref());
        let got: Vec<(&str, String)> = shape(&logs)
            .into_iter()
            .flat_map(|(part, files)| files.into_iter().map(move |file| (part, file)))
            .collect();
        let want: Vec<(&str, String)> = want.iter().map(|(p, f)| (*p, (*f).to_owned())).collect();
        assert_eq!(got, want, "{id}");
    }
}

#[test]
fn mysql_reads_a_relative_log_against_datadir_or_its_default() {
    // (datadir line, error log found)
    let cases = [
        ("", "/var/lib/mysql/error.log"),
        ("datadir = /data/mysql\n", "/data/mysql/error.log"),
    ];
    for (datadir, want) in cases {
        let conf = format!("[mysqld]\n{datadir}log_error = error.log\nslow_query_log = 1\n");
        let host = Fs::default()
            .unit("mysqld.service", "")
            .file("/etc/my.cnf", &conf)
            .host();
        let logs = logs_beside(svc(&host, "mysql").as_ref(), &[NO_HOST_NAME]);
        assert_eq!(shape(&logs), [("error", strings(&[want]))], "{datadir}");
    }
}

#[test]
fn mysql_names_unnamed_logs_as_mysqld_does() {
    /// The unit, the host name, the config and each part and file found.
    type Case = (
        &'static str,
        &'static str,
        String,
        &'static [(&'static str, &'static str)],
    );
    let all = "general_log = 1\nslow_query_log = 1\n";
    let cases: [Case; 5] = [
        (
            "mysql.service",
            "db1.example.com",
            format!("[mysqld]\nlog_error\n{all}"),
            &[
                ("error", "/var/lib/mysql/db1.err"),
                ("general", "/var/lib/mysql/db1.log"),
                ("slow", "/var/lib/mysql/db1-slow.log"),
            ],
        ),
        (
            "mysql.service",
            "db1",
            format!("[mysqld]\ndatadir = /data\nlog_error = mysql-error\n{all}"),
            &[
                ("error", "/data/mysql-error.err"),
                ("general", "/data/db1.log"),
                ("slow", "/data/db1-slow.log"),
            ],
        ),
        (
            "mysql.service",
            "db1",
            "[mysqld]\nlog_error = /var/log/mysql/error.log\n".to_owned(),
            &[("error", "/var/log/mysql/error.log")],
        ),
        (
            "mariadb.service",
            "db1.example.com",
            format!("[mariadb]\nlog_basename = mdb\n{all}"),
            &[
                ("error", "/var/lib/mysql/mdb.err"),
                ("general", "/var/lib/mysql/mdb.log"),
                ("slow", "/var/lib/mysql/mdb-slow.log"),
            ],
        ),
        (
            "mariadb.service",
            "db1",
            "[mariadb]\nlog_basename = /var/log/mysql/mdb\ngeneral_log = 1\n".to_owned(),
            &[
                ("error", "/var/log/mysql/mdb.err"),
                ("general", "/var/log/mysql/mdb.log"),
            ],
        ),
    ];
    for (unit, name, conf, want) in cases {
        let host = Fs::default()
            .unit(unit, "")
            .file("/etc/my.cnf", &conf)
            .named(name)
            .host();
        let logs = logs_of(svc(&host, "mysql").as_ref());
        let want: Vec<(&str, Vec<String>)> = want
            .iter()
            .map(|(part, file)| (*part, strings(&[file])))
            .collect();
        assert_eq!(shape(&logs), want, "{name}: {conf}");
    }
}

#[test]
fn haproxy_reads_the_local_socket_from_the_journal_and_names_a_remote_target() {
    let unit = "[Service]\nEnvironment=\"CONFIG=/etc/haproxy/haproxy.cfg\"\nExecStart=/usr/sbin/haproxy -Ws -f $CONFIG -p /run/h.pid $EXTRAOPTS\n";
    let host = Fs::default()
        .unit("haproxy.service", unit)
        .file("/etc/haproxy/haproxy.cfg", HAPROXY)
        .host();
    let logs = logs_beside(
        svc(&host, "haproxy").as_ref(),
        &["log `10.1.1.1:514` is not the local syslog socket"],
    );
    assert_eq!(shape(&logs), [("journal", strings(&["haproxy.service"]))]);

    let conf = "frontend a\n  log 10.1.1.1:514 local2\n";
    let host = Fs::default().file("/etc/haproxy/haproxy.cfg", conf).host();
    let why = resolve(svc(&host, "haproxy").as_ref()).unwrap_err();
    assert!(
        why.contains("log `10.1.1.1:514` is not the local syslog socket"),
        "{why}"
    );
}

#[test]
fn squid_reads_the_defaults_it_documents_and_a_syslog_target_from_the_journal() {
    let host = Fs::default()
        .unit("squid.service", "")
        .file("/etc/squid/squid.conf", SQUID)
        .host();
    let logs = logs_beside(svc(&host, "squid").as_ref(), &[]);
    assert_eq!(
        shape(&logs),
        [
            ("access", strings(&["/var/log/squid/access.log"])),
            ("cache", strings(&["/var/log/squid/cache.log"])),
        ]
    );

    let host = Fs::default()
        .unit("squid.service", "")
        .file("/etc/squid/squid.conf", SQUID)
        .file("/etc/squid/conf.d/log.conf", SQUID_EXTRA)
        .host();
    let logs = logs_beside(
        svc(&host, "squid").as_ref(),
        &["access_log `udp://10.0.0.2:5000` is not a file"],
    );
    assert_eq!(
        shape(&logs),
        [
            ("journal", strings(&["squid.service"])),
            ("cache", strings(&["/var/log/squid/cache.log"])),
        ]
    );
}

#[test]
fn squid_with_a_trimmed_config_falls_back_to_the_stock_files() {
    let host = Fs::default()
        .file("/etc/squid/squid.conf", "http_port 3128\n")
        .host();
    let logs = logs_of(svc(&host, "squid").as_ref());
    assert_eq!(
        shape(&logs),
        [
            ("access", strings(&["/var/log/squid/access.log"])),
            ("cache", strings(&["/var/log/squid/cache.log"])),
        ]
    );
}

#[test]
fn bind_reads_only_the_channels_a_category_sends_to() {
    let host = Fs::default()
        .unit("named.service", "")
        .file("/etc/bind/named.conf", NAMED)
        .file("/etc/bind/named.conf.options", NAMED_OPTIONS)
        .file("/etc/bind/named.conf.local", "")
        .host();
    let logs = logs_of(svc(&host, "bind").as_ref());
    assert_eq!(
        shape(&logs),
        [
            (
                "log",
                strings(&["/var/log/named/default.log", "/var/cache/bind/queries.log"])
            ),
            ("journal", strings(&["named.service"])),
        ]
    );
}

#[test]
fn bind_with_no_logging_statement_logs_to_syslog_and_a_relative_file_needs_a_directory() {
    let host = Fs::default()
        .unit("named.service", "")
        .file("/etc/named.conf", "options { recursion yes; };\n")
        .host();
    let logs = logs_of(svc(&host, "bind").as_ref());
    assert_eq!(shape(&logs), [("journal", strings(&["named.service"]))]);

    let conf = "logging { channel q { file \"q.log\"; }; category default { q; }; };\n";
    let host = Fs::default().file("/etc/named.conf", conf).host();
    let why = resolve(svc(&host, "bind").as_ref()).unwrap_err();
    assert!(why.contains("channel file `q.log` is relative"), "{why}");
}

#[test]
fn postfix_reads_its_mail_log_file_or_the_journal_of_both_units() {
    let host = Fs::default()
        .unit("postfix.service", "")
        .unit("postfix@.service", "")
        .file("/etc/postfix/main.cf", POSTFIX)
        .host();
    let logs = logs_of(svc(&host, "postfix").as_ref());
    assert_eq!(
        shape(&logs),
        [(
            "journal",
            strings(&["postfix.service", "postfix@-.service"])
        )]
    );

    let host = Fs::default()
        .file("/etc/postfix/main.cf", POSTFIX_FILE)
        .host();
    let logs = logs_of(svc(&host, "postfix").as_ref());
    assert_eq!(
        shape(&logs),
        [("mail", strings(&["/var/lib/postfix/mail.log"]))]
    );

    let host = Fs::default()
        .file("/etc/postfix/main.cf", "maillog_file = $nowhere/m.log\n")
        .host();
    let why = resolve(svc(&host, "postfix").as_ref()).unwrap_err();
    assert!(
        why.contains("`$nowhere/m.log` names a variable the config does not set"),
        "{why}"
    );
}

#[test]
fn dovecot_reads_top_level_log_paths_and_defaults_to_the_journal() {
    let host = Fs::default()
        .unit("dovecot.service", "")
        .file("/etc/dovecot/dovecot.conf", DOVECOT)
        .file("/etc/dovecot/conf.d/10-logging.conf", DOVECOT_LOGGING)
        .host();
    let logs = logs_of(svc(&host, "dovecot").as_ref());
    assert_eq!(
        shape(&logs),
        [(
            "log",
            strings(&["/var/log/dovecot.log", "/var/log/dovecot-info.log"])
        )]
    );

    let host = Fs::default()
        .unit("dovecot.service", "")
        .file("/etc/dovecot/dovecot.conf", DOVECOT)
        .host();
    let logs = logs_beside(svc(&host, "dovecot").as_ref(), &[]);
    assert_eq!(shape(&logs), [("journal", strings(&["dovecot.service"]))]);
}

#[test]
fn slapd_reads_its_log_file_from_the_config_database_or_slapd_conf() {
    let host = Fs::default()
        .unit("slapd.service", "")
        .file("/etc/ldap/slapd.d/cn=config.ldif", SLAPD_LDIF)
        .host();
    let found = resolve(svc(&host, "openldap").as_ref()).unwrap();
    assert_eq!(found[0].1, Path::new("/etc/ldap/slapd.d/cn=config.ldif"));
    assert_eq!(
        shape(&found[0].2),
        [
            ("log", strings(&["/var/log/slapd/slapd.log"])),
            ("journal", strings(&["slapd.service"])),
        ]
    );

    let host = Fs::default()
        .file("/etc/openldap/slapd.conf", SLAPD_CONF)
        .host();
    let logs = logs_of(svc(&host, "openldap").as_ref());
    assert_eq!(shape(&logs), [("log", strings(&["/var/log/slapd.log"]))]);

    let host = Fs::default()
        .unit("slapd.service", "")
        .file("/etc/ldap/slapd.d/cn=config.ldif", "dn: cn=config\n")
        .host();
    let logs = logs_of(svc(&host, "openldap").as_ref());
    assert_eq!(shape(&logs), [("journal", strings(&["slapd.service"]))]);
}

#[test]
fn samba_reads_the_global_log_file_with_substitutions_as_wildcards() {
    let host = Fs::default()
        .unit("smbd.service", "")
        .unit("nmbd.service", "")
        .file("/etc/samba/smb.conf", SMB)
        .host();
    let logs = logs_of(svc(&host, "samba").as_ref());
    assert_eq!(shape(&logs), [("log", strings(&["/var/log/samba/log.*"]))]);

    let host = Fs::default()
        .unit("smbd.service", "")
        .unit("nmbd.service", "")
        .file("/etc/samba/smb.conf", SMB_JOURNAL)
        .host();
    let logs = logs_of(svc(&host, "samba").as_ref());
    assert_eq!(
        shape(&logs),
        [("journal", strings(&["smbd.service", "nmbd.service"]))]
    );

    // A domain controller is a service apart, which a file server's name doesn't turn on.
    let host = Fs::default()
        .unit("samba-ad-dc.service", "")
        .file("/etc/samba/smb.conf", SMB)
        .host();
    assert!(svc(&host, "samba").installed().is_err());
    let logs = logs_of(svc(&host, "samba-ad").as_ref());
    assert_eq!(shape(&logs), [("log", strings(&["/var/log/samba/log.*"]))]);

    // An included file goes on in the section its include sits in.
    let host = Fs::default()
        .unit("smbd.service", "")
        .file(
            "/etc/samba/smb.conf",
            "[global]\n   include = /etc/samba/log.conf\n[printers]\n   log file = /not/this\n",
        )
        .file("/etc/samba/log.conf", "log file = /srv/samba/log.%m\n")
        .host();
    let logs = logs_of(svc(&host, "samba").as_ref());
    assert_eq!(shape(&logs), [("log", strings(&["/srv/samba/log.*"]))]);

    // With no log file the daemons write the compiled-in default, and their stderr reaches the journal.
    let host = Fs::default()
        .unit("smbd.service", "")
        .file(
            "/etc/samba/smb.conf",
            "[global]\n   workgroup = WORKGROUP\n",
        )
        .host();
    let logs = logs_of(svc(&host, "samba").as_ref());
    assert_eq!(
        shape(&logs),
        [
            ("log", strings(&["/var/log/samba/log.*"])),
            ("journal", strings(&["smbd.service"]))
        ]
    );
}

#[test]
fn a_config_that_cannot_be_found_stops_at_step_two_naming_the_candidates() {
    let host = Fs::default().unit("squid.service", "").host();
    let squid = svc(&host, "squid");
    let copy = squid.installed().unwrap().remove(0);
    let why = squid.config_of(&copy).unwrap_err();
    assert!(why.contains("/etc/squid/squid.conf"), "{why}");
    assert!(why.contains("discover.overrides"), "{why}");
}

#[test]
fn discovery_names_each_found_log_and_each_skipped_service() {
    let host = Fs::default()
        .unit("nginx.service", "")
        .file("/etc/nginx/nginx.conf", NGINX)
        .file("/etc/nginx/mime.types", "")
        .unit("squid.service", "")
        .unit("dovecot.service", "")
        .file("/etc/dovecot/dovecot.conf", DOVECOT)
        .file("/etc/postfix/main.cf", POSTFIX_FILE)
        .host();
    let services = all(&host);
    let section = DiscoverSection {
        services: ServiceSelection::All,
        ..DiscoverSection::default()
    };
    let report = discover(&built_in(), &services, &section, &HashSet::new());
    let mut names: Vec<&str> = report.found.iter().map(|d| d.section.name()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "dovecot-journal",
            "nginx-access",
            "nginx-error",
            "postfix-mail"
        ]
    );
    let skipped = report.skipped.join("\n");
    for needle in [
        "squid: installed, but its config was not found:",
        "bind: not installed: none of systemd unit named.service",
        "mysql: not installed:",
    ] {
        assert!(skipped.contains(needle), "{needle}\n{skipped}");
    }
    assert!(
        !skipped.lines().any(|line| line.starts_with("nginx")),
        "{skipped}"
    );
}

#[test]
fn logs_from_inside_containers_are_read_when_asked_for() {
    let services = all(&Fs::default()
        .unit("docker.service", "")
        .unit("kubelet.service", "")
        .file(
            "/etc/kubernetes/manifests/kube-apiserver.yaml",
            "spec:\n  containers:\n  - command:\n    - --audit-log-path=/var/log/audit/kube.log\n",
        )
        .host());
    let every = ServiceSelection::All;
    let docker = ServiceSelection::None;
    let host = ["docker-journal", "kube-control-plane-audit"];
    let nested = ["docker-containers", "coredns-pods"];
    for (services_asked, containers, want, left_out) in [
        (&every, false, &host[..], &nested[..]),
        (&every, true, &[host, nested].concat()[..], &[][..]),
        (
            &docker,
            false,
            &["docker-journal"][..],
            &["docker-containers", "kube-control-plane-audit"],
        ),
        (
            &docker,
            true,
            &["docker-journal", "docker-containers"][..],
            &["coredns-pods"],
        ),
    ] {
        let section = DiscoverSection {
            services: *services_asked,
            by_profile: ["docker".to_owned()].into(),
            containers,
            ..DiscoverSection::default()
        };
        let report = discover(&built_in(), &services, &section, &HashSet::new());
        let found: Vec<&str> = report.found.iter().map(|d| d.section.name()).collect();
        for name in want {
            assert!(found.contains(name), "{name} {section:?}\n{found:?}");
        }
        for name in left_out {
            assert!(!found.contains(name), "{name} {section:?}\n{found:?}");
        }
        let said = "docker: its container logs are read with `discover.containers: true`";
        assert_eq!(
            report.left_out.iter().any(|line| line == said),
            left_out.contains(&"docker-containers"),
            "{:?}",
            report.left_out
        );
        assert!(
            !report
                .skipped
                .iter()
                .any(|line| line.contains("container logs")),
            "{:?}",
            report.skipped
        );
    }
}

#[test]
fn a_container_log_left_out_is_no_fault_and_a_taken_name_is_not_left_out() {
    let services = all(&Fs::default()
        .unit("docker.service", "")
        .file("/etc/docker/daemon.json", r#"{"log-driver": "local"}"#)
        .host());
    let look = |containers, taken: &[&str]| {
        let section = DiscoverSection {
            services: ServiceSelection::All,
            containers,
            ..DiscoverSection::default()
        };
        let taken = strings(taken).into_iter().collect();
        discover(&built_in(), &services, &section, &taken)
    };
    let driver = |line: &String| line.contains("`local`");
    let off = look(false, &[]);
    assert!(!off.skipped.iter().any(driver), "{:?}", off.skipped);
    let on = look(true, &[]);
    assert!(on.skipped.iter().any(driver), "{:?}", on.skipped);
    let docker = |report: &agent_core::discover::Report| {
        (report.left_out.iter()).any(|line| line.starts_with("docker:"))
    };
    assert!(docker(&off), "{:?}", off.left_out);
    assert!(!docker(&look(false, &["docker-containers"])));
}

#[test]
fn a_container_folder_others_can_write_is_named_only_with_the_switch_on() {
    for (unit, service, folder) in [
        ("docker.service", "docker", "/var/lib/docker"),
        ("kubelet.service", "coredns", "/var/log/pods"),
    ] {
        let mut host = Fs::default()
            .unit(unit, "")
            .file(&format!("{folder}/containers/a"), "");
        host.loose = Some(folder.to_owned());
        let services = all(&host.host());
        for containers in [false, true] {
            let section = DiscoverSection {
                services: ServiceSelection::All,
                containers,
                ..DiscoverSection::default()
            };
            let report = discover(&built_in(), &services, &section, &HashSet::new());
            let names = |lines: &[String], text: &str| {
                let of = |line: &&String| line.starts_with(&format!("{service}:"));
                lines.iter().filter(of).any(|line| line.contains(text))
            };
            assert_eq!(
                names(&report.skipped, "others can write it"),
                containers,
                "{service}: {:?}",
                report.skipped
            );
            assert_eq!(
                names(&report.left_out, "container logs"),
                !containers,
                "{service}: {:?}",
                report.left_out
            );
        }
    }
}

#[test]
fn a_target_the_agent_cannot_read_is_named_beside_the_logs_it_does() {
    let host = Fs::default()
        .unit("nginx.service", "")
        .file("/etc/nginx/nginx.conf", NGINX)
        .file("/etc/nginx/sites-enabled/default", NGINX_SITE)
        .host();
    let section = DiscoverSection {
        services: ServiceSelection::All,
        ..DiscoverSection::default()
    };
    let report = discover(&built_in(), &all(&host), &section, &HashSet::new());
    assert!(
        report
            .found
            .iter()
            .any(|d| d.section.name() == "nginx-access")
    );
    for needle in [
        "nginx: access_log `syslog:server=10.0.0.9:514,facility=local7` goes to a syslog server",
        "nginx: error_log `logs/api-error.log` is relative to nginx's prefix",
    ] {
        assert!(
            report.skipped.iter().any(|line| line.starts_with(needle)),
            "{needle}"
        );
    }
}

#[test]
fn an_override_replaces_the_logs_of_every_copy_with_one_source() {
    let host = Fs::default()
        .file("/etc/postgresql/16/main/postgresql.conf", "")
        .file("/etc/postgresql/16/other/postgresql.conf", "")
        .file("/srv/pg.conf", "")
        .unit("postgresql@.service", "")
        .host();
    let mut section = DiscoverSection {
        services: ServiceSelection::All,
        ..DiscoverSection::default()
    };
    section.overrides.insert(
        "postgresql".into(),
        ServiceOverride {
            config: None,
            paths: vec!["/srv/pg/*.log".into()],
            ..ServiceOverride::default()
        },
    );
    let report = discover(&built_in(), &all(&host), &section, &HashSet::new());
    let pg: Vec<_> = report
        .found
        .iter()
        .filter(|d| d.section.name().starts_with("postgresql"))
        .collect();
    assert_eq!(pg.len(), 1);
    assert_eq!(pg[0].section.name(), "postgresql-files");
    assert!(pg[0].reason.contains("discover.overrides.postgresql"));

    // One config in place of each cluster's still leaves each its own journal and file.
    section.overrides.insert(
        "postgresql".into(),
        ServiceOverride {
            config: Some("/srv/pg.conf".into()),
            ..ServiceOverride::default()
        },
    );
    let report = discover(&built_in(), &all(&host), &section, &HashSet::new());
    let mut names: Vec<&str> = report.found.iter().map(|d| d.section.name()).collect();
    names.retain(|name| name.starts_with("postgresql"));
    assert_eq!(
        names,
        [
            "postgresql-16-main-journal",
            "postgresql-16-main-stderr",
            "postgresql-16-other-journal",
            "postgresql-16-other-stderr"
        ]
    );
}

#[test]
fn the_real_host_reads_text_lists_sorted_and_finds_no_unit_that_is_not_there() {
    let dir = std::env::temp_dir().join(format!("agent-linux-fs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("b.conf"), "b").unwrap();
    std::fs::write(dir.join("a.conf"), "a").unwrap();
    let host = FsHost;
    assert_eq!(host.list_dir(&dir).unwrap(), ["a.conf", "b.conf"]);
    assert_eq!(host.read_text(&dir.join("a.conf")).unwrap(), "a");
    assert!(host.exists(&dir) && !host.exists(&dir.join("c.conf")));
    assert!(
        host.read_text(&dir.join("c.conf"))
            .unwrap_err()
            .to_string()
            .contains("cannot be opened")
    );
    assert!(host.list_dir(&dir.join("c")).is_err());
    assert!(
        host.read_text(&dir)
            .unwrap_err()
            .to_string()
            .contains("not a regular file")
    );
    #[cfg(unix)]
    {
        let masked = dir.join("masked.conf");
        std::os::unix::fs::symlink("/dev/null", &masked).unwrap();
        assert_eq!(host.read_text(&masked).unwrap(), "");
        let other = dir.join("zero.conf");
        std::os::unix::fs::symlink("/dev/zero", &other).unwrap();
        host.read_text(&other).unwrap_err();
        // Anyone could have put a link in this folder.
        let open = dir.join("open");
        std::fs::create_dir(&open).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o777);
        std::fs::set_permissions(&open, mode).unwrap();
        let planted = open.join("masked.conf");
        std::os::unix::fs::symlink("/dev/null", &planted).unwrap();
        let refused = host.read_text(&planted).unwrap_err();
        assert!(matches!(refused, Unread::Untrusted(_)), "{refused}");
    }
    assert!(
        host.unit_file("no-such-unit-for-hyperi-agent.service")
            .is_none()
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_real_platform_accounts_for_every_linux_service_on_this_host() {
    let catalogue = built_in();
    let services = LinuxPlatform.services(&catalogue).unwrap();
    let section = DiscoverSection {
        services: ServiceSelection::All,
        ..DiscoverSection::default()
    };
    let report = discover(&catalogue, &services, &section, &HashSet::new());
    for entry in catalogue
        .entries()
        .iter()
        .filter(|entry| entry.os == "linux")
    {
        let prefix = format!("{}-", entry.id);
        // `docker-snap` stands for no `docker`.
        let longer = |name: &str| {
            catalogue.entries().iter().any(|other| {
                let rest = name.strip_prefix(other.id.as_str());
                other.id.starts_with(&prefix) && rest.is_some_and(|r| r.starts_with([':', '-']))
            })
        };
        let found = report.found.iter().any(|d| {
            let name = d.section.name();
            name.starts_with(&prefix) && !longer(name)
        });
        let mut told = report.skipped.iter().chain(&report.left_out);
        let skipped = told.any(|line| {
            let rest = line.strip_prefix(entry.id.as_str());
            rest.is_some_and(|rest| rest.starts_with([':', '-'])) && !longer(line)
        });
        assert!(
            found || skipped,
            "{} is neither found nor told as skipped",
            entry.id
        );
    }
}

/// What `id` reads on `fs`, and a piece of each line that names what it passed over.
type Read = (
    &'static str,
    &'static str,
    Fs,
    Shape<'static>,
    &'static [&'static str],
);

#[test]
fn each_condition_of_a_service_decides_what_is_read() {
    let with = |unit: &str, path: &str, conf: &str| Fs::default().unit(unit, "").file(path, conf);
    let samba = |conf: &str| {
        let conf = format!("[global]\n{conf}");
        with("smbd.service", "/etc/samba/smb.conf", &conf)
    };
    let slapd = |path: &str, conf: &str| with("slapd.service", path, conf);
    let journal = |unit: &str| ("journal", strings(&[unit]));
    let log = |path: &str| ("log", strings(&[path]));
    let squid_documented = "#  TAG: access_log\n#Default:\n# access_log daemon:/srv/s/a.log squid\n#\n#  TAG: cache_log\n#Default:\n# cache_log /srv/s/c.log\n";
    let bind_comments = "logging {\n  // old; category xfer-in { default_syslog; };\n  /* channel gone { file \"/not/b.log\"; };\n     category default { gone; }; */\n  # old; category queries { default_syslog; };\n  channel q { file \"/srv/n/q.log\"; }; // category x { default_syslog; };\n  category default { q; };\n};\n";
    let rows: Vec<Read> = vec![
        (
            "a ServerRoot is taken before the config's own folders",
            "apache",
            with(
                "httpd.service",
                "/etc/httpd/conf/httpd.conf",
                "ServerRoot /srv/httpd\nErrorLog logs/error_log\n",
            )
            .file("/srv/httpd/logs/error_log", "")
            .file("/etc/httpd/logs/error_log", ""),
            vec![("error", strings(&["/srv/httpd/logs/error_log"]))],
            &[],
        ),
        (
            "a mail log file with the unit present",
            "postfix",
            with("postfix.service", "/etc/postfix/main.cf", POSTFIX_FILE),
            vec![("mail", strings(&["/var/lib/postfix/mail.log"]))],
            &[],
        ),
        (
            "an empty maillog_file",
            "postfix",
            with(
                "postfix.service",
                "/etc/postfix/main.cf",
                "maillog_file =\n",
            ),
            vec![journal("postfix.service")],
            &[],
        ),
        (
            "olcLogFileOnly",
            "openldap",
            slapd(
                "/etc/ldap/slapd.d/cn=config.ldif",
                "olcLogFile: /srv/l/s.log\nolcLogFileOnly: TRUE\n",
            ),
            vec![log("/srv/l/s.log")],
            &[],
        ),
        (
            "logfile-only",
            "openldap",
            slapd(
                "/etc/ldap/slapd.conf",
                "logfile /srv/l/s.log\nlogfile-only on\n",
            ),
            vec![log("/srv/l/s.log")],
            &[],
        ),
        (
            "a log file and logging to systemd",
            "samba",
            samba("log file = /srv/s/log.%m\nlogging = systemd\n"),
            vec![log("/srv/s/log.*"), journal("smbd.service")],
            &[],
        ),
        (
            "a log file and logging to syslog too",
            "samba",
            samba("log file = /srv/s/log.%m\nlogging = file syslog@1\n"),
            vec![log("/srv/s/log.*"), journal("smbd.service")],
            &[],
        ),
        (
            "a log file and syslog only",
            "samba",
            samba("log file = /srv/s/log.%m\nsyslog only = yes\n"),
            vec![log("/srv/s/log.*"), journal("smbd.service")],
            &[],
        ),
        (
            "logging to a file with none named",
            "samba",
            samba("logging = file\n"),
            vec![log("/var/log/samba/log.*"), journal("smbd.service")],
            &[],
        ),
        (
            "documented paths that aren't the usual ones",
            "squid",
            with("squid.service", "/etc/squid/squid.conf", squid_documented),
            vec![
                ("access", strings(&["/srv/s/a.log"])),
                ("cache", strings(&["/srv/s/c.log"])),
            ],
            &[],
        ),
        (
            "each kind of comment",
            "bind",
            with("named.service", "/etc/named.conf", bind_comments),
            vec![log("/srv/n/q.log")],
            &[],
        ),
        (
            "containerd's own unit",
            "containerd",
            Fs::default().unit("containerd.service", ""),
            vec![journal("containerd.service")],
            &[],
        ),
        (
            "a log folder under the data directory",
            "postgresql",
            Fs::default().file(
                "/etc/postgresql/16/main/postgresql.conf",
                "data_directory = '/srv/pg'\nlogging_collector = on\nlog_directory = 'log'\nlog_filename = 'pg.log'\n",
            ),
            vec![("stderr", strings(&["/srv/pg/log/pg.log"]))],
            &[],
        ),
        (
            "a remote target beside a file",
            "squid",
            with(
                "squid.service",
                "/etc/squid/squid.conf",
                "access_log udp://192.0.2.1:514\naccess_log /srv/s/a.log\ncache_log none\n",
            ),
            vec![("access", strings(&["/srv/s/a.log"]))],
            &["access_log `udp://192.0.2.1:514` is not a file the agent can read"],
        ),
    ];
    check_reads(rows);
}

/// A host with one unit and one config file.
fn with(unit: &str, path: &str, conf: &str) -> Fs {
    Fs::default().unit(unit, "").file(path, conf)
}

fn journal(unit: &str) -> (&'static str, Vec<String>) {
    ("journal", strings(&[unit]))
}

fn file(part: &'static str, path: &str) -> (&'static str, Vec<String>) {
    (part, strings(&[path]))
}

#[test]
fn tomcats_and_php_fpms_packaged_configs_give_their_logs_and_a_moved_one_is_found() {
    let tomcat = |base: &str, unit: &str| {
        let under = |leaf: &str| format!("{base}/logs/{leaf}");
        let catalina = [
            "catalina.*.log",
            "localhost.*.log",
            "manager.*.log",
            "host-manager.*.log",
        ];
        let catalina = catalina.map(under).to_vec();
        let access = vec![under("localhost_access_log.*.txt")];
        vec![("access", access), ("catalina", catalina), journal(unit)]
    };
    let tomcat_rhel = || {
        Fs::default()
            .unit("tomcat.service", TOMCAT_UNIT)
            .file("/etc/tomcat/tomcat.conf", TOMCAT_CONF)
            .file("/usr/share/tomcat/conf/server.xml", "")
    };
    let start = |version: &str| {
        let conf = format!("/etc/php/{version}/fpm/php-fpm.conf");
        format!("[Service]\nExecStart=/usr/sbin/php-fpm --fpm-config {conf}\n")
    };
    let fpm_debian = || {
        Fs::default()
            .unit("php8.4-fpm.service", &start("8.4"))
            .file("/etc/php/8.4/fpm/php-fpm.conf", FPM_DEBIAN)
            .file("/etc/php/8.4/fpm/pool.d/www.conf", FPM_POOL_DEBIAN)
    };
    let older = FPM_DEBIAN.replace("8.4", "8.2");
    let fpm_rhel = |main: &str, pool: &str| {
        with("php-fpm.service", "/etc/php-fpm.conf", main).file("/etc/php-fpm.d/www.conf", pool)
    };
    let fpm_syslog = FPM_RHEL.replace("/var/log/php-fpm/error.log", "syslog");
    let fpm_moved = FPM_POOL_RHEL.replace("/var/log/php-fpm", "/srv/fpm");

    check_reads(vec![
        (
            "Debian's unit",
            "tomcat",
            Fs::default()
                .unit("tomcat11.service", TOMCAT11_UNIT)
                .file("/var/lib/tomcat11/conf/server.xml", ""),
            tomcat("/var/lib/tomcat11", "tomcat11.service"),
            &[],
        ),
        (
            "RHEL's unit, which sets no CATALINA_BASE",
            "tomcat",
            tomcat_rhel(),
            tomcat("/usr/share/tomcat", "tomcat.service"),
            &[],
        ),
        (
            "a CATALINA_BASE of the site's own",
            "tomcat",
            tomcat_rhel()
                .file("/etc/sysconfig/tomcat", "CATALINA_BASE=\"/srv/tomcat\"\n")
                .file("/srv/tomcat/conf/server.xml", ""),
            tomcat("/srv/tomcat", "tomcat.service"),
            &[],
        ),
        (
            "a CATALINA_HOME moved in RHEL's environment file",
            "tomcat",
            Fs::default()
                .unit("tomcat.service", TOMCAT_UNIT)
                .file(
                    "/etc/tomcat/tomcat.conf",
                    &TOMCAT_CONF.replace("/usr/share/tomcat", "/opt/tomcat"),
                )
                .file("/opt/tomcat/conf/server.xml", ""),
            tomcat("/opt/tomcat", "tomcat.service"),
            &[],
        ),
        (
            "a newer version that a boot doesn't start",
            "tomcat",
            tomcat_rhel()
                .unit("tomcat11.service", TOMCAT11_UNIT)
                .file("/var/lib/tomcat11/conf/server.xml", "")
                .file("/etc/systemd/system/multi-user.target.wants/tomcat.service", ""),
            {
                let mut reads = tomcat("/usr/share/tomcat", "tomcat.service");
                reads[2] = ("journal", strings(&["tomcat11.service", "tomcat.service"]));
                reads
            },
            &[],
        ),
        (
            "a unit that sets CATALINA_HOME alone",
            "tomcat",
            Fs::default()
                .unit("tomcat9.service", "Environment=CATALINA_HOME=/opt/tomcat\n")
                .file("/opt/tomcat/conf/server.xml", ""),
            tomcat("/opt/tomcat", "tomcat9.service"),
            &[],
        ),
        (
            "Debian's config",
            "php-fpm",
            fpm_debian(),
            vec![file("error", "/var/log/php8.4-fpm.log")],
            &[],
        ),
        (
            "two versions, of which the newer is read",
            "php-fpm",
            fpm_debian()
                .unit("php8.2-fpm.service", &start("8.2"))
                .file("/etc/php/8.2/fpm/php-fpm.conf", &older),
            vec![file("error", "/var/log/php8.4-fpm.log")],
            &[],
        ),
        (
            "two versions, of which a boot starts the older",
            "php-fpm",
            fpm_debian()
                .unit("php8.2-fpm.service", &start("8.2"))
                .file("/etc/php/8.2/fpm/php-fpm.conf", &older)
                .file("/etc/systemd/system/multi-user.target.wants/php8.2-fpm.service", ""),
            vec![file("error", "/var/log/php8.2-fpm.log")],
            &[],
        ),
        (
            "RHEL's config",
            "php-fpm",
            fpm_rhel(FPM_RHEL, FPM_POOL_RHEL),
            vec![
                file("error", "/var/log/php-fpm/error.log"),
                file("slow", "/var/log/php-fpm/www-slow.log"),
                file("php", "/var/log/php-fpm/www-error.log"),
            ],
            &[],
        ),
        (
            "SUSE's unit, which names its config",
            "php-fpm",
            Fs::default()
                .unit(
                    "php-fpm.service",
                    "ExecStart=/usr/sbin/php-fpm --nodaemonize --fpm-config /etc/php8/fpm/php-fpm.conf\n",
                )
                .file("/etc/php8/fpm/php-fpm.conf", "[global]\nerror_log = /var/log/php-fpm.log\n"),
            vec![file("error", "/var/log/php-fpm.log")],
            &[],
        ),
        (
            "moved logs, and the error log to syslog",
            "php-fpm",
            fpm_rhel(&fpm_syslog, &fpm_moved),
            vec![
                journal("php-fpm.service"),
                file("slow", "/srv/fpm/www-slow.log"),
                file("php", "/srv/fpm/www-error.log"),
            ],
            &[],
        ),
        (
            "a pool's access log, and its errors to stderr",
            "php-fpm",
            fpm_rhel(
                &FPM_RHEL.replace("/var/log/php-fpm/error.log", "/proc/self/fd/2"),
                "[www]\naccess.log = /srv/$pool/access.log\nphp_value[error_log] = /srv/fpm/e.log ; ours\n\
                 [api]\naccess.log = /srv/$pool/access.log\n",
            ),
            vec![
                journal("php-fpm.service"),
                ("access", strings(&["/srv/www/access.log", "/srv/api/access.log"])),
                file("php", "/srv/fpm/e.log"),
            ],
            &[],
        ),
    ]);
}

#[test]
fn a_cache_or_lighttpds_packaged_config_gives_its_log_and_a_moved_one_is_found() {
    let redis = |conf: &str| with("redis-server.service", "/etc/redis/redis.conf", conf);
    let redis_log = |to: &str| redis(&REDIS_DEBIAN.replace("/var/log/redis/redis-server.log", to));
    let valkey = |unit: &str, conf: &str| with(unit, "/etc/valkey/valkey.conf", conf);
    let lighttpd = |conf: &str| with("lighttpd.service", "/etc/lighttpd/lighttpd.conf", conf);
    let lighttpd_rhel = |conf: &str| {
        lighttpd(conf).file("/etc/lighttpd/modules.conf", "").file(
            "/etc/lighttpd/conf.d/access_log.conf",
            "accesslog.filename = log_root + \"/access.log\"\n",
        )
    };

    check_reads(vec![
        (
            "Debian's config",
            "redis",
            redis(REDIS_DEBIAN),
            vec![file("server", "/var/log/redis/redis-server.log")],
            &[],
        ),
        (
            "a logfile under dir",
            "redis",
            redis(
                &REDIS_DEBIAN
                    .replace("/var/log/redis/redis-server.log", "\"r.log\"")
                    .replace("dir /var/lib/redis", "dir /srv/redis"),
            ),
            vec![file("server", "/srv/redis/r.log")],
            &[],
        ),
        (
            "an empty logfile",
            "redis",
            redis_log("\"\""),
            vec![journal("redis-server.service")],
            &[],
        ),
        (
            "syslog beside the file",
            "redis",
            redis(&REDIS_DEBIAN.replace("# syslog-enabled no", "syslog-enabled yes")),
            vec![
                file("server", "/var/log/redis/redis-server.log"),
                journal("redis-server.service"),
            ],
            &[],
        ),
        (
            "Debian's config",
            "valkey",
            valkey("valkey-server.service", VALKEY_DEBIAN),
            vec![file("server", "/var/log/valkey/valkey-server.log")],
            &[],
        ),
        (
            "RHEL's config",
            "valkey",
            valkey("valkey.service", VALKEY_RHEL),
            vec![file("server", "/var/log/valkey/valkey.log")],
            &[],
        ),
        (
            "a moved logfile",
            "valkey",
            valkey(
                "valkey.service",
                &VALKEY_RHEL.replace("/var/log/valkey/", "/srv/v/"),
            ),
            vec![file("server", "/srv/v/valkey.log")],
            &[],
        ),
        (
            "a logfile under dir",
            "valkey",
            valkey(
                "valkey.service",
                &VALKEY_RHEL
                    .replace("/var/log/valkey/valkey.log", "v.log")
                    .replace("dir ./", "dir /srv/v"),
            ),
            vec![file("server", "/srv/v/v.log")],
            &[],
        ),
        (
            "Debian's config",
            "lighttpd",
            lighttpd(LIGHTTPD_DEBIAN),
            vec![file("error", "/var/log/lighttpd/error.log")],
            &[],
        ),
        (
            "Debian's access log, enabled and moved",
            "lighttpd",
            lighttpd(LIGHTTPD_DEBIAN).file(
                "/etc/lighttpd/conf-enabled/10-accesslog.conf",
                "accesslog.filename = \"/srv/l/access.log\"\n",
            ),
            vec![
                file("error", "/var/log/lighttpd/error.log"),
                file("access", "/srv/l/access.log"),
            ],
            &[],
        ),
        (
            "RHEL's config",
            "lighttpd",
            lighttpd_rhel(LIGHTTPD_RHEL),
            vec![
                file("error", "/var/log/lighttpd/error.log"),
                file("access", "/var/log/lighttpd/access.log"),
            ],
            &[],
        ),
        (
            "a moved log folder",
            "lighttpd",
            lighttpd_rhel(&LIGHTTPD_RHEL.replace("\"/var/log/lighttpd\"", "\"/srv/light\"")),
            vec![
                file("error", "/srv/light/error.log"),
                file("access", "/srv/light/access.log"),
            ],
            &[],
        ),
        (
            "settings with no spaces, one in a condition and one from the environment",
            "lighttpd",
            lighttpd(
                "var.top=\"/srv\"\nserver.errorlog=top+\"/e.log\"\n\
                 $HTTP[\"host\"]==\"a\"{accesslog.filename=\"/srv/a.log\"}\n\
                 accesslog.filename=env.LOGS+\"/b.log\"\n",
            ),
            vec![file("error", "/srv/e.log"), file("access", "/srv/a.log")],
            &["accesslog.filename `env.LOGS+\"/b.log\"` is not an absolute path"],
        ),
    ]);
}

#[test]
fn a_mail_or_file_servers_packaged_config_gives_its_log_and_a_moved_one_is_found() {
    let autogenerated = "/var/lib/exim4/config.autogenerated";
    let exim_debian = |conf: &str| with("exim4.service", autogenerated, conf);
    let exim_rhel = |conf: &str| with("exim.service", "/etc/exim/exim.conf", conf);
    let ftp = |path: &str, conf: String| with("vsftpd.service", path, &conf);
    let ftp_debian = |extra| ftp("/etc/vsftpd.conf", format!("{VSFTPD_DEBIAN}{extra}"));
    let ftp_rhel = |extra| ftp("/etc/vsftpd/vsftpd.conf", format!("{VSFTPD_RHEL}{extra}"));
    let proftpd = |path: &str, conf: &str| with("proftpd.service", path, conf);
    let proftpd_debian = |conf: &str| proftpd("/etc/proftpd/proftpd.conf", conf);

    check_reads(vec![
        (
            "Debian's config",
            "exim",
            exim_debian(EXIM_DEBIAN),
            vec![file("log", "/var/log/exim*/*log")],
            &[],
        ),
        (
            "RHEL's config",
            "exim",
            exim_rhel(EXIM_RHEL),
            vec![file("log", "/var/log/exim*/*log")],
            &[],
        ),
        (
            "a moved log_file_path",
            "exim",
            exim_debian(&format!("log_file_path = /srv/m/%slog\n{EXIM_DEBIAN}")),
            vec![file("log", "/srv/m/*log")],
            &[],
        ),
        (
            "syslog listed before the file",
            "exim",
            exim_rhel(&EXIM_RHEL.replace(
                "begin acl",
                "log_file_path = syslog : /srv/m/%s.log\nbegin acl",
            )),
            vec![journal("exim.service"), file("log", "/srv/m/*.log")],
            &[],
        ),
        (
            "a list with no space in it, in an included file",
            "exim",
            exim_rhel(&format!(".include \"/etc/exim/log.conf\"\n{EXIM_RHEL}"))
                .file("/etc/exim/log.conf", "log_file_path=/srv/m/%s.log:syslog\n"),
            vec![file("log", "/srv/m/*.log"), journal("exim.service")],
            &[],
        ),
        (
            "the default path beside syslog",
            "exim",
            exim_debian(&format!("log_file_path = :syslog\n{EXIM_DEBIAN}")),
            vec![file("log", "/var/log/exim*/*log"), journal("exim4.service")],
            &[],
        ),
        (
            "Debian's config",
            "vsftpd",
            ftp_debian(""),
            vec![file("log", "/var/log/vsftpd.log")],
            &[],
        ),
        (
            "RHEL's config",
            "vsftpd",
            ftp_rhel(""),
            vec![file("xferlog", "/var/log/xferlog")],
            &[],
        ),
        (
            "a moved log of its own",
            "vsftpd",
            ftp_debian("vsftpd_log_file=/srv/f/v.log\n"),
            vec![file("log", "/srv/f/v.log")],
            &[],
        ),
        (
            "both logs, each moved",
            "vsftpd",
            ftp_rhel("dual_log_enable=YES\nvsftpd_log_file=/srv/f/v.log\nxferlog_file=/srv/f/x\n"),
            vec![file("log", "/srv/f/v.log"), file("xferlog", "/srv/f/x")],
            &[],
        ),
        (
            "its own log sent to syslog",
            "vsftpd",
            ftp_debian("syslog_enable=YES\n"),
            vec![journal("vsftpd.service")],
            &[],
        ),
        (
            "Debian's config",
            "proftpd",
            proftpd_debian(PROFTPD_DEBIAN),
            vec![
                file("xferlog", "/var/log/proftpd/xferlog"),
                file("log", "/var/log/proftpd/proftpd.log"),
                file("controls", "/var/log/proftpd/controls.log"),
            ],
            &[NO_FILE, NO_FILE],
        ),
        (
            "RHEL's config, which names no SystemLog or TransferLog",
            "proftpd",
            proftpd("/etc/proftpd.conf", PROFTPD_RHEL),
            vec![
                file("controls", "/var/log/proftpd/controls.log"),
                journal("proftpd.service"),
                file("xferlog", "/var/log/xferlog"),
            ],
            &[NO_FILE],
        ),
        (
            "a config its unit names, and a log that goes to syslog",
            "proftpd",
            Fs::default()
                .unit(
                    "proftpd.service",
                    "ExecStart=/usr/sbin/proftpd -n -c /srv/ftp/p.conf\n",
                )
                .file(
                    "/srv/ftp/p.conf",
                    "SystemLog /srv/ftp/p.log\nTransferLog NONE\nExtendedLog syslog:info ALL\n",
                ),
            vec![file("log", "/srv/ftp/p.log"), journal("proftpd.service")],
            &[],
        ),
        (
            "a moved log, and no transfer log",
            "proftpd",
            proftpd_debian("SystemLog /srv/ftp/p.log\nTransferLog NONE\n"),
            vec![file("log", "/srv/ftp/p.log")],
            &[],
        ),
        (
            "the logs of a virtual host and of the modules",
            "proftpd",
            proftpd_debian(
                "SystemLog /srv/ftp/p.log\nTransferLog NONE\nServerLog /srv/ftp/v.log\n\
                 SFTPLog /srv/ftp/sftp.log\nTLSLog /srv/ftp/tls.log\nBanLog /srv/ftp/ban.log\n",
            ),
            vec![
                ("log", strings(&["/srv/ftp/p.log", "/srv/ftp/v.log"])),
                (
                    "module",
                    strings(&["/srv/ftp/sftp.log", "/srv/ftp/tls.log", "/srv/ftp/ban.log"]),
                ),
            ],
            &[],
        ),
    ]);
}

#[test]
fn a_sign_in_or_vpn_servers_packaged_config_gives_its_log_and_a_moved_one_is_found() {
    let radius_debian = |conf: &str| {
        with(
            "freeradius.service",
            "/etc/freeradius/3.0/radiusd.conf",
            conf,
        )
    };
    let radius_rhel = |conf: &str| with("radiusd.service", "/etc/raddb/radiusd.conf", conf);
    let dse = |conf: &str| Fs::default().file("/etc/dirsrv/slapd-probe/dse.ldif", conf);
    let ds_log = |part, leaf: &str| file(part, &format!("/var/log/dirsrv/slapd-probe/{leaf}"));
    let ds_stock = || {
        vec![
            ds_log("access", "access"),
            ds_log("security", "security"),
            ds_log("errors", "errors"),
        ]
    };
    let kdc = |conf: &str| with("krb5kdc.service", "/etc/krb5.conf", conf);
    let vpn = |conf: &str| Fs::default().file("/etc/openvpn/server/server.conf", conf);

    check_reads(vec![
        (
            "Debian's config",
            "freeradius",
            radius_debian(RADIUS_DEBIAN),
            vec![file("log", "/var/log/freeradius/radius.log")],
            &[],
        ),
        (
            "RHEL's config, whose log folder names another setting",
            "freeradius",
            radius_rhel(RADIUS_RHEL),
            vec![file("log", "/var/log/radius/radius.log")],
            &[],
        ),
        (
            "a moved log folder",
            "freeradius",
            radius_rhel(&RADIUS_RHEL.replace("${localstatedir}/log/radius", "/srv/radius")),
            vec![file("log", "/srv/radius/radius.log")],
            &[],
        ),
        (
            "a log file named without its folder",
            "freeradius",
            radius_rhel(&RADIUS_RHEL.replace("${logdir}/radius.log", "main.log")),
            vec![file("log", "/var/log/radius/main.log")],
            &[],
        ),
        (
            "a log under another setting's folder, two settings deep",
            "freeradius",
            radius_rhel(
                &RADIUS_RHEL
                    .replace("${logdir}/radius.log", "${raddbdir}/r.log")
                    .replace(
                        "prefix = /usr",
                        "sysconfdir = ${prefix}/etc\nprefix = /opt/r",
                    ),
            ),
            vec![file("log", "/opt/r/etc/raddb/r.log")],
            &[],
        ),
        (
            "sent to syslog",
            "freeradius",
            radius_debian(&RADIUS_DEBIAN.replace("destination = files", "destination = syslog")),
            vec![journal("freeradius.service")],
            &[],
        ),
        (
            "a new instance's config",
            "389-ds",
            dse(DSE_LDIF),
            ds_stock(),
            &[],
        ),
        (
            "a moved log, with both audit logs on",
            "389-ds",
            dse(&format!(
                "{}nsslapd-auditlog-logging-enabled: on\nnsslapd-auditfaillog-logging-enabled: on\n",
                DSE_LDIF
                    .replace("/var/log/dirsrv/slapd-probe/errors", "/srv/ds/errors")
                    .replace(
                        "auditfaillog: /var/log/dirsrv/slapd-probe/audit",
                        "auditfaillog: /srv/ds/fail",
                    )
            )),
            vec![
                ds_log("access", "access"),
                ds_log("security", "security"),
                file("errors", "/srv/ds/errors"),
                (
                    "audit",
                    strings(&["/var/log/dirsrv/slapd-probe/audit", "/srv/ds/fail"]),
                ),
            ],
            &[],
        ),
        (
            "failed changes alone, to a file named in base64",
            "389-ds",
            dse(
                "nsslapd-auditlog: /srv/ds/audit\nnsslapd-auditfaillog:: L3Nydi9kcy9mYWls\n\
                 nsslapd-auditfaillog-logging-enabled: on\n",
            ),
            vec![file("audit", "/srv/ds/fail")],
            &[],
        ),
        (
            "an instance whose name is long enough to fold a line",
            "389-ds",
            dse(
                "nsslapd-errorlog: /var/log/dirsrv/slapd-IDM-CORP-EXAMPLE-COM-AU-SITE-ONE/er\n rors\n",
            ),
            vec![file(
                "errors",
                "/var/log/dirsrv/slapd-IDM-CORP-EXAMPLE-COM-AU-SITE-ONE/errors",
            )],
            &[],
        ),
        (
            "Debian's config, which has no [logging]",
            "krb5-kdc",
            kdc(KRB5_DEBIAN),
            vec![journal("krb5kdc.service")],
            &[],
        ),
        (
            "RHEL's config",
            "krb5-kdc",
            kdc(KRB5_RHEL),
            vec![
                file("kdc", "/var/log/krb5kdc.log"),
                file("kadmin", "/var/log/kadmind.log"),
            ],
            &[],
        ),
        (
            "one moved log, and the other daemon on the default",
            "krb5-kdc",
            kdc("[logging]\n default = FILE=/srv/k/all.log\n kdc = FILE:/srv/k/kdc.log\n"),
            vec![
                file("kadmin", "/srv/k/all.log"),
                file("kdc", "/srv/k/kdc.log"),
            ],
            &[],
        ),
        (
            "a target in kdc.conf beside those in krb5.conf",
            "krb5-kdc",
            kdc(KRB5_RHEL).file(
                "/var/kerberos/krb5kdc/kdc.conf",
                "[logging]\n kdc = FILE:/srv/k/kdc.log\n",
            ),
            vec![
                ("kdc", strings(&["/srv/k/kdc.log", "/var/log/krb5kdc.log"])),
                file("kadmin", "/var/log/kadmind.log"),
            ],
            &[],
        ),
        (
            "a moved log of each kind",
            "openvpn",
            vpn(&format!("{OPENVPN}log /srv/vpn/a.log\nlog-append b.log\n")),
            vec![(
                "log",
                strings(&["/srv/vpn/a.log", "/etc/openvpn/server/b.log"]),
            )],
            &[],
        ),
        (
            "a log under the folder `cd` names",
            "openvpn",
            vpn(&format!("{OPENVPN}cd /srv/vpn\nlog a.log\n")),
            vec![file("log", "/srv/vpn/a.log")],
            &[],
        ),
        (
            "a config straight in Debian's folder",
            "openvpn",
            Fs::default().file(
                "/etc/openvpn/office.conf",
                "log-append /var/log/office.log\n",
            ),
            vec![file("log", "/var/log/office.log")],
            &[],
        ),
    ]);
}

fn check_reads(rows: Vec<Read>) {
    for (case, id, fs, want, passed_over) in rows {
        let logs = logs_beside(svc(&fs.host(), id).as_ref(), passed_over);
        assert_eq!(shape(&logs), want, "{id}: {case}");
    }
}

#[test]
fn a_flag_in_a_container_hosts_unit_is_read_as_the_service_does() {
    let with = |unit: &str, path: &str, conf: &str| Fs::default().unit(unit, "").file(path, conf);
    let journal = |unit: &str| ("journal", strings(&[unit]));
    let rows: Vec<Read> = vec![
        (
            "k3s flags in the unit, which win over its config",
            "k3s",
            with(
                "k3s.service",
                "/etc/rancher/k3s/config.yaml",
                "data-dir: /srv/other\n",
            )
            .unit(
                "k3s.service",
                "ExecStart=/usr/local/bin/k3s \\\n    server \\\n\t'--data-dir' \\\n\t'/srv/k3s' \\\n\t'--kube-apiserver-arg=audit-log-path=/srv/audit.log' \\\n\t'--kube-apiserver-arg=v=2'\n",
            ),
            vec![
                journal("k3s.service"),
                (
                    "containerd",
                    strings(&["/srv/k3s/agent/containerd/containerd.log"]),
                ),
                ("audit", strings(&["/srv/audit.log"])),
            ],
            &[],
        ),
        (
            "a k3s agent's config from its unit, with an empty data-dir",
            "k3s",
            Fs::default()
                .unit("k3s-agent.service", "ExecStart=/usr/local/bin/k3s agent -c /srv/k.yaml\n")
                .file("/srv/k.yaml", "data-dir: ''\n")
                .file("/etc/rancher/k3s/config.yaml", "data-dir: /srv/unused\n"),
            vec![
                journal("k3s-agent.service"),
                (
                    "containerd",
                    strings(&["/var/lib/rancher/k3s/agent/containerd/containerd.log"]),
                ),
            ],
            &[],
        ),
        (
            "an RKE2 server's config from its unit, beside an agent unit that isn't enabled",
            "rke2",
            Fs::default()
                .unit(
                    "rke2-server.service",
                    "ExecStart=/x server --config=/srv/r.yaml\n",
                )
                .unit(
                    "rke2-agent.service",
                    "ExecStart=/x agent -c /srv/old.yaml -d /srv/old\n",
                )
                .file(
                    "/etc/systemd/system/multi-user.target.wants/rke2-server.service",
                    "",
                )
                .file("/srv/r.yaml", "data-dir: /srv/r\n")
                .file("/srv/old.yaml", "data-dir: /srv/older\n"),
            vec![
                (
                    "journal",
                    strings(&["rke2-server.service", "rke2-agent.service"]),
                ),
                ("kubelet", strings(&["/srv/r/agent/logs/kubelet.log"])),
                (
                    "containerd",
                    strings(&["/srv/r/agent/containerd/containerd.log"]),
                ),
            ],
            &[],
        ),
        (
            "RKE2's config and data-dir from one unit, with neither enabled",
            "rke2",
            Fs::default()
                .unit(
                    "rke2-server.service",
                    "ExecStart=/x server --config=/srv/r.yaml -d /srv/r\n",
                )
                .unit(
                    "rke2-agent.service",
                    "ExecStart=/x agent -c /srv/old.yaml -d /srv/old\n",
                )
                .file("/srv/r.yaml", "")
                .file("/srv/old.yaml", ""),
            vec![
                (
                    "journal",
                    strings(&["rke2-server.service", "rke2-agent.service"]),
                ),
                ("kubelet", strings(&["/srv/r/agent/logs/kubelet.log"])),
                (
                    "containerd",
                    strings(&["/srv/r/agent/containerd/containerd.log"]),
                ),
            ],
            &[],
        ),
        (
            "a k3s config that isn't there",
            "k3s",
            Fs::default().unit(
                "k3s.service",
                "ExecStart=/x server --config /srv/gone.yaml\n",
            ),
            vec![
                journal("k3s.service"),
                (
                    "containerd",
                    strings(&["/var/lib/rancher/k3s/agent/containerd/containerd.log"]),
                ),
            ],
            &["config /srv/gone.yaml not read: it does not exist"],
        ),
        (
            "an RKE2 server's data-dir and audit log from its unit",
            "rke2",
            Fs::default()
                .unit(
                    "rke2-server.service",
                    "ExecStart=/usr/local/bin/rke2 server -d /srv/r --kube-apiserver-arg audit-log-path=/srv/audit.log\n",
                ),
            vec![
                journal("rke2-server.service"),
                ("kubelet", strings(&["/srv/r/agent/logs/kubelet.log"])),
                (
                    "containerd",
                    strings(&["/srv/r/agent/containerd/containerd.log"]),
                ),
                ("audit", strings(&["/srv/audit.log"])),
            ],
            &[],
        ),
        (
            "dockerd's data-root flag, and a driver with no file",
            "docker",
            Fs::default()
                .unit(
                    "docker.service",
                    "ExecStart=/usr/bin/dockerd --data-root=/srv/d --config-file /srv/d.json\n",
                )
                .file("/srv/d.json", "{\"log-driver\": \"local\"}"),
            vec![
                journal("docker.service"),
                ("containers", strings(&["/srv/d/containers/*/*-json.log"])),
            ],
            &["log_driver `local` writes no file"],
        ),
        (
            "dockerd's data-root from an environment file, and a remapped user",
            "docker",
            with(
                "docker.service",
                "/etc/docker/daemon.json",
                "{\"userns-remap\": \"default\"}",
            )
            .unit(
                "docker.service",
                "Environment=ROOT=/srv/old\nEnvironmentFile=/etc/gone\nEnvironmentFile=-/etc/default/docker\nExecStart=/usr/bin/dockerd --data-root ${ROOT}\n",
            )
            .file("/etc/default/docker", "# moved\nROOT=\"/srv/d\"\n"),
            vec![
                journal("docker.service"),
                (
                    "containers",
                    strings(&[
                        "/srv/d/containers/*/*-json.log",
                        "/srv/d/[0-9]*.[0-9]*/containers/*/*-json.log",
                    ]),
                ),
            ],
            &[],
        ),
        (
            "dockerd's log-driver flag, and a daemon.json that isn't there",
            "docker",
            Fs::default().unit(
                "docker.service",
                "ExecStart=/usr/bin/dockerd --log-driver=syslog --config-file /srv/gone.json\n",
            ),
            vec![
                journal("docker.service"),
                (
                    "containers",
                    strings(&["/var/lib/docker/containers/*/*-json.log"]),
                ),
            ],
            &[
                "config /srv/gone.json not read: it does not exist",
                "log_driver `syslog` writes no file",
            ],
        ),
        (
            "the Docker snap's driver, and its empty data-root",
            "docker-snap",
            with(
                "snap.docker.dockerd.service",
                "/var/snap/docker/current/config/daemon.json",
                "{\"data-root\": \"\", \"log-driver\": \"local\"}",
            ),
            vec![
                journal("snap.docker.dockerd.service"),
                (
                    "containers",
                    strings(&["/var/snap/docker/common/var-lib-docker/containers/*/*-json.log"]),
                ),
            ],
            &["log_driver `local` writes no file"],
        ),
        (
            "an empty data-root and the journald driver",
            "docker",
            with(
                "docker.service",
                "/etc/docker/daemon.json",
                "{\"data-root\": \"\"}",
            )
            .unit(
                "docker.service",
                "ExecStart=/usr/bin/dockerd --log-driver journald\n",
            ),
            vec![
                journal("docker.service"),
                (
                    "containers",
                    strings(&["/var/lib/docker/containers/*/*-json.log"]),
                ),
            ],
            &[],
        ),
    ];
    check_reads(rows);
}

#[test]
fn a_flag_a_comment_or_an_empty_value_is_read_as_the_service_does() {
    let with = |unit: &str, path: &str, conf: &str| Fs::default().unit(unit, "").file(path, conf);
    let journal = |unit: &str| ("journal", strings(&[unit]));
    let log = |path: &str| ("log", strings(&[path]));
    let rows: Vec<Read> = vec![
        (
            "a logging block's own include",
            "bind",
            with(
                "named.service",
                "/etc/named.conf",
                "options { include \"/etc/named.dir\"; };\nlogging { include \"/etc/named.log\"; };\n",
            )
            .file("/etc/named.dir", "directory \"/srv/n\";\n")
            .file(
                "/etc/named.log",
                "channel q { file \"q.log\"; };\ncategory default { q; };\n",
            ),
            vec![log("/srv/n/q.log")],
            &[],
        ),
        (
            "comments after Dovecot's braces, and one in quotes",
            "dovecot",
            with(
                "dovecot.service",
                "/etc/dovecot/dovecot.conf",
                "log_timestamp = \"%H { # \"\nlog_path = /srv/d.log\nnamespace a { # one\n  log_path = /srv/no.log\n} # a\ninfo_log_path = /srv/i.log\n",
            ),
            vec![("log", strings(&["/srv/d.log", "/srv/i.log"]))],
            &[],
        ),
        (
            "an empty value of Dovecot's, which unsets the one before it",
            "dovecot",
            with(
                "dovecot.service",
                "/etc/dovecot/dovecot.conf",
                "log_path = /srv/d.log\ninfo_log_path = /srv/old.log\ninfo_log_path = \"\" # none\ndebug_log_path =\n",
            ),
            vec![log("/srv/d.log")],
            &[],
        ),
        (
            "httpd logging to its own stderr",
            "apache",
            with(
                "httpd.service",
                "/srv/h.conf",
                "ErrorLog /dev/stderr\nTransferLog /srv/t.log\n",
            )
            .unit("httpd.service", "ExecStart=/usr/sbin/httpd -f /srv/h.conf\n"),
            vec![
                journal("httpd.service"),
                ("access", strings(&["/srv/t.log"])),
            ],
            &[],
        ),
        (
            "httpd logging to its own stdout",
            "apache",
            with(
                "httpd.service",
                "/etc/httpd/conf/httpd.conf",
                "ErrorLog /dev/stdout\n",
            ),
            vec![journal("httpd.service")],
            &[],
        ),
        (
            "a `;` after a value of envvars",
            "apache",
            with(
                "apache2.service",
                "/etc/apache2/apache2.conf",
                "ErrorLog ${LOGS}/error.log\nCustomLog ${MORE}/a.log combined\n",
            )
            .file(
                "/etc/apache2/envvars",
                "export LOGS=/srv/a;\nexport MORE=/srv/c; export X=1\n",
            ),
            vec![
                ("error", strings(&["/srv/a/error.log"])),
                ("access", strings(&["/srv/c/a.log"])),
            ],
            &[],
        ),
        (
            "a `;` in quotes in envvars, and one before a command that exports nothing",
            "apache",
            with(
                "apache2.service",
                "/etc/apache2/apache2.conf",
                "ErrorLog ${LOGS}/error.log\nCustomLog ${MORE}/a.log combined\n",
            )
            .file(
                "/etc/apache2/envvars",
                "export LOGS='/srv/a;b'; LOGS=/srv/tmp true\nexport MORE=\"/srv/c;d\"\n",
            ),
            vec![
                ("error", strings(&["/srv/a;b/error.log"])),
                ("access", strings(&["/srv/c;d/a.log"])),
            ],
            &[],
        ),
        (
            "a comment after a value of envvars",
            "apache",
            with(
                "apache2.service",
                "/etc/apache2/apache2.conf",
                "ErrorLog ${APACHE_LOG_DIR}/error.log\n",
            )
            .file(
                "/etc/apache2/envvars",
                "export LOCK=/a && export APACHE_LOG_DIR=/srv/a # moved; export APACHE_LOG_DIR=/srv/b\n",
            ),
            vec![("error", strings(&["/srv/a/error.log"]))],
            &[],
        ),
        (
            "every -f of HAProxy, one of them a folder",
            "haproxy",
            with("haproxy.service", "/srv/h/a.cfg", "global\n  daemon\n")
                .unit(
                    "haproxy.service",
                    "Environment=\"DIR=/srv/h.d\"\nExecStart=/usr/sbin/haproxy -Ws -f /srv/h/a.cfg -f $DIR\n",
                )
                .file("/srv/h.d/b.cfg", "global\n  log /dev/log local0\n")
                .file("/srv/h.d/c.txt", "global\n  log 192.0.2.1 local0\n"),
            vec![journal("haproxy.service")],
            &[],
        ),
        (
            "a relative -f of HAProxy",
            "haproxy",
            with(
                "haproxy.service",
                "/srv/a.cfg",
                "global\n  log /dev/log local0\n",
            )
            .unit(
                "haproxy.service",
                "ExecStart=/usr/sbin/haproxy -f /srv/a.cfg -f extra.cfg\n",
            ),
            vec![journal("haproxy.service")],
            &["config extra.cfg not read: it is relative"],
        ),
        (
            "a relative -f of HAProxy before the others",
            "haproxy",
            with("haproxy.service", "/etc/haproxy/haproxy.cfg", "global\n")
                .unit(
                    "haproxy.service",
                    "ExecStart=/usr/sbin/haproxy -f extra.cfg -f /srv/a.cfg -f /srv/b.cfg\n",
                )
                .file("/srv/a.cfg", "global\n")
                .file("/srv/b.cfg", "global\n  log /dev/log local0\n"),
            vec![journal("haproxy.service")],
            &["config extra.cfg not read: it is relative"],
        ),
        (
            "a comment after a section header",
            "mysql",
            with(
                "mysql.service",
                "/etc/mysql/my.cnf",
                "[client]\n[mysqld] # the server\nlog_error = /srv/m.err\n",
            ),
            vec![("error", strings(&["/srv/m.err"]))],
            &[],
        ),
    ];
    check_reads(rows);
}

#[test]
fn postgresql_reads_its_config_beside_a_folder_with_none() {
    let include_dir = "include_dir = 'conf.d'\nlogging_collector = on\nlog_directory = '/srv/pg'\nlog_filename = 'pg.log'\n";
    let rows: Vec<Read> = vec![
        (
            "PostgreSQL's conf.d with no config in it",
            "postgresql",
            Fs::default()
                .file("/etc/postgresql/16/main/postgresql.conf", include_dir)
                .file("/etc/postgresql/16/main/conf.d/README", ""),
            vec![("stderr", strings(&["/srv/pg/pg.log"]))],
            &[],
        ),
        (
            "a conf.d of PostgreSQL's that isn't there",
            "postgresql",
            Fs::default().file("/etc/postgresql/16/main/postgresql.conf", include_dir),
            vec![("stderr", strings(&["/srv/pg/pg.log"]))],
            &[],
        ),
        (
            "a clusters' folder that can't be listed, beside a unit of its own",
            "postgresql",
            Fs::default()
                .file(
                    "/srv/data/postgresql.conf",
                    "logging_collector = on\nlog_directory = '/srv/pg'\nlog_filename = 'pg.log'\n",
                )
                .unit("postgresql.service", "Environment=PGDATA=/srv/data\n")
                .file("/etc/postgresql", ""),
            vec![("stderr", strings(&["/srv/pg/pg.log"]))],
            &["/etc/postgresql: cannot be listed"],
        ),
    ];
    check_reads(rows);
}

#[test]
fn a_haproxy_folder_of_more_configs_than_are_read_says_so() {
    let mut fs = Fs::default().unit("haproxy.service", "ExecStart=/usr/sbin/haproxy -f /srv/h\n");
    for n in 0..=2000 {
        fs = fs.file(&format!("/srv/h/{n:04}.cfg"), "");
    }
    let fs = fs.file("/srv/h/0000.cfg", "global\n  log /dev/log local0\n");
    let cut = "/srv/h/*.cfg names more than 2000 files: the rest are not read";
    let logs = logs_beside(svc(&fs.host(), "haproxy").as_ref(), &[cut]);
    assert_eq!(shape(&logs), [("journal", strings(&["haproxy.service"]))]);
}

/// Two logs of one part, a file and the journal, are two sources.
#[test]
fn logs_that_share_a_part_name_are_each_read() {
    let text = "id: site\nname: Site\nos: linux\ninstalled:\n  - unit: site.service\nvalues:\n  dir:\n    unit_arg: { unit: site.service, flag: -d }\n    default: /srv\nlogs:\n  - part: main\n    file: '{dir}/site.log'\n  - part: main\n    each: { const: x }\n    rules:\n      - { journal: true }\n  - part: other\n    file: /srv/other.log\n";
    let definition = agent_core::catalogue::parse(text, "site.yaml").unwrap();
    // A folder in the drop-in's place fails the read.
    let drop_in = "/etc/systemd/system/site.service.d/x.conf";
    let host = Fs::default()
        .unit("site.service", "")
        .file(&format!("{drop_in}/y"), "")
        .host();
    let service: Arc<dyn Service> = Arc::new(agent_core::catalogue::DefinedService::new(
        Arc::new(definition),
        host,
        None,
    ));
    let section = DiscoverSection {
        services: ServiceSelection::All,
        ..DiscoverSection::default()
    };
    let report = discover(&Catalogue::default(), &[service], &section, &HashSet::new());
    let names: Vec<(&str, bool)> = report
        .found
        .iter()
        .map(|d| {
            let file = matches!(d.section, SourceSection::File(_));
            (d.section.name(), file)
        })
        .collect();
    let want = [
        ("site-main", true),
        ("site-journal", false),
        ("site-other", true),
    ];
    assert_eq!(names, want);
    let unread = |line: &String| line.contains(drop_in);
    assert!(report.skipped.iter().any(unread), "{:?}", report.skipped);
}

/// What a log's own rules cover stays covered wherever the service's config sends the log.
#[test]
fn a_log_keeps_its_rules_when_the_config_sends_it_to_the_journal() {
    let text = r#"
id: site
name: Site
os: linux
installed: [unit: site.service]
config: [file: /etc/site.conf]
format: keyvalue
logs:
  - part: service
    journal: true
    filters: [{ action: drop, expression: event.service }]
  - part: access
    each: { setting: access_log }
    rules: [{ match: stderr, journal: true }, { file: "{value}" }]
    filters: [{ action: drop, expression: event.access }]
    profiles: { lean: [{ action: drop, expression: event.lean }] }
  - part: access
    file: /srv/extra.log
    filters: [{ action: drop, expression: event.access }, { action: drop, expression: event.extra }]
"#;
    let definition = agent_core::catalogue::parse(text, "site.yaml").unwrap();
    let definition = Arc::new(definition);
    let cases = [
        (
            "stderr",
            None,
            [
                ("site-service", vec!["event.access", "event.service"]),
                ("site-access", vec!["event.access", "event.extra"]),
            ],
        ),
        (
            "stderr",
            Some("lean"),
            [
                ("site-service", vec!["event.lean", "event.service"]),
                ("site-access", vec!["event.access", "event.extra"]),
            ],
        ),
        (
            "/srv/access.log",
            None,
            [
                ("site-access", vec!["event.access", "event.extra"]),
                ("site-service", vec!["event.service"]),
            ],
        ),
    ];
    for (target, profile, want) in cases {
        let host = Fs::default()
            .unit("site.service", "")
            .file("/etc/site.conf", &format!("access_log = {target}\n"))
            .host();
        let service = agent_core::catalogue::DefinedService::new(definition.clone(), host, None);
        let section: DiscoverSection = serde_json::from_value(serde_json::json!({
            "services": "all",
            "overrides": { "site": { "profile": profile } },
        }))
        .unwrap();
        let service: Arc<dyn Service> = Arc::new(service);
        let report = discover(&Catalogue::default(), &[service], &section, &HashSet::new());
        let got: Vec<(&str, Vec<&str>)> = report
            .found
            .iter()
            .map(|d| {
                let rules = d.section.filters().iter();
                (
                    d.section.name(),
                    rules.map(|r| r.expression.as_str()).collect(),
                )
            })
            .collect();
        assert_eq!(got, want, "{target} {profile:?} {:?}", report.skipped);
    }
}

#[test]
fn a_config_file_is_held_to_its_mode_its_owner_and_its_size() {
    let modes = [
        ("conf", 0o755),
        ("inc", 0o755),
        ("logs", 0o755),
        ("inclogs", 0o755),
    ];
    let tree = Tree::new(100, modes, &[("conf/a.conf", "a"), ("conf/open.conf", "a")]);
    let path = |name: &str| tree.root.join("conf").join(name);
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o666);
    std::fs::set_permissions(path("open.conf"), mode).unwrap();
    let refused = FsHost.read_text(&path("open.conf")).unwrap_err();
    assert!(matches!(refused, Unread::Untrusted(_)), "{refused}");

    let id = std::process::Command::new("id")
        .arg("-un")
        .output()
        .unwrap();
    let me = String::from_utf8(id.stdout).unwrap().trim().to_owned();
    assert_eq!(
        FsHost.read_text_owned_by(&path("a.conf"), &me).unwrap(),
        "a"
    );
    // Root's own files pass for every owner.
    if me != "root" {
        let another = if me == "daemon" { "nobody" } else { "daemon" };
        let refused = FsHost.read_text_owned_by(&path("a.conf"), another);
        assert!(matches!(refused, Err(Unread::Untrusted(_))), "{refused:?}");
    }

    let cap = 4 << 20;
    for (bytes, read) in [(cap, true), (cap + 1, false)] {
        std::fs::write(path("a.conf"), vec![b'#'; bytes]).unwrap();
        match FsHost.read_text(&path("a.conf")) {
            Ok(text) => assert!(read && text.len() == bytes, "{bytes} bytes were read"),
            Err(why) => {
                assert!(!read, "{bytes} bytes: {why}");
                assert!(why.to_string().contains("is larger than"), "{why}");
            }
        }
    }
}

/// A config tree on disk with each folder set to its mode: `conf` holds the root config, `inc`
/// the file it includes, `logs` the log the root config names and `inclogs` the one the
/// include names. An `@` in a file's text is the tree's root.
#[cfg(unix)]
struct Tree {
    root: PathBuf,
}

#[cfg(unix)]
impl Tree {
    fn new(n: usize, modes: [(&str, u32); 4], files: &[(&str, &str)]) -> Self {
        use std::os::unix::fs::PermissionsExt;

        let root =
            std::env::temp_dir().join(format!("agent-linux-trust-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        let tree = Self { root };
        for (dir, _) in modes {
            std::fs::create_dir_all(tree.root.join(dir)).unwrap();
        }
        for (file, text) in files {
            let path = tree.root.join(file);
            std::fs::write(&path, text.replace('@', &tree.root.display().to_string())).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        for (dir, mode) in modes {
            std::fs::set_permissions(tree.root.join(dir), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }
        tree
    }

    fn path(&self, rest: &str) -> String {
        self.root.join(rest).display().to_string()
    }
}

#[cfg(unix)]
impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Each file of a [`Tree`] and its text.
#[cfg(unix)]
type Files = &'static [(&'static str, &'static str)];

#[cfg(unix)]
#[test]
fn an_include_or_a_log_folder_others_can_write_is_refused_and_named() {
    let nginx_files: Files = &[
        (
            "conf/service.conf",
            "error_log @/logs/error.log;\nhttp {\n  include @/inc/*.conf;\n}\n",
        ),
        ("inc/site.conf", "access_log @/inclogs/access.log;\n"),
    ];
    let dovecot_files: Files = &[
        (
            "conf/service.conf",
            "log_path = @/logs/error.log\n!include @/inc/*.conf\n",
        ),
        ("inc/site.conf", "info_log_path = @/inclogs/access.log\n"),
    ];
    let open = 0o777;
    let owned = 0o755;
    let sticky = 0o1777;
    let group = 0o775;
    let both: &[&str] = &["logs/error.log", "inclogs/access.log"];
    // (conf, inc, logs, inclogs folder modes, the logs read, what is named as refused, with
    // `<path>` for a path in the tree). A config folder is held to the file trust check, and a
    // log folder only to the log folder check, which a group write or the sticky bit passes.
    let cases: [([u32; 4], &[&str], &[&str]); 6] = [
        ([owned; 4], both, &[]),
        ([owned, owned, sticky, owned], both, &[]),
        ([owned, owned, group, owned], both, &[]),
        (
            [owned, open, owned, owned],
            &["logs/error.log"],
            &["config file <inc/site.conf> not read: it fails the file trust check"],
        ),
        (
            [owned, owned, open, owned],
            &["inclogs/access.log"],
            &["log <logs/error.log> not read: its folder fails the log folder check"],
        ),
        (
            [open, owned, owned, owned],
            &[],
            &["config file <conf/service.conf> not read: it fails the file trust check"],
        ),
    ];
    let installed = Installed {
        instance: None,
        detail: String::new(),
    };
    let host: Arc<dyn Host> = Arc::new(FsHost);
    let services: [(Arc<dyn Service>, Files); 2] = [
        (nginx(&host), nginx_files),
        (svc(&host, "dovecot"), dovecot_files),
    ];
    for (n, ((service, files), (modes, read, refused))) in services
        .iter()
        .flat_map(|svc| cases.iter().map(move |case| (svc, case)))
        .enumerate()
    {
        let [conf, inc, logs, inclogs] = *modes;
        let tree = Tree::new(
            n,
            [
                ("conf", conf),
                ("inc", inc),
                ("logs", logs),
                ("inclogs", inclogs),
            ],
            files,
        );
        let case = format!("{} {:?}", service.id(), modes.map(|m| format!("{m:o}")));
        let result = service.logs_from(&installed, &tree.root.join("conf/service.conf"));
        let (paths, lines): (Vec<String>, Vec<String>) = match result {
            Ok(found) => (
                found
                    .sources
                    .iter()
                    .filter_map(|log| match &log.section {
                        SourceSection::File(file) => Some(file.paths.clone()),
                        _ => None,
                    })
                    .flatten()
                    .collect(),
                found.refused,
            ),
            Err(none) => (Vec::new(), vec![none.why]),
        };
        let want: Vec<String> = read.iter().map(|p| tree.path(p)).collect();
        if n == 0 {
            use std::os::unix::fs::MetadataExt;

            let mine = std::fs::metadata(&tree.root).unwrap().uid();
            let root_owner = std::fs::metadata("/").unwrap().uid();
            assert!(
                mine == root_owner || host.trust_folder(Path::new("/")).is_ok(),
                "a log folder owned by another account passes"
            );
        }
        assert_eq!(paths, want, "{case}: the logs read");
        assert_eq!(lines.len(), refused.len(), "{case}: {lines:?}");
        for (line, needle) in lines.iter().zip(refused.iter()) {
            let (head, rest) = needle.split_once('<').unwrap();
            let (rel, tail) = rest.split_once('>').unwrap();
            let needle = format!("{head}{}{tail}", tree.path(rel));
            assert!(line.contains(&needle), "{case}: {line}");
        }
    }
}
