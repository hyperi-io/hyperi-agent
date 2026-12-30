// Project:   hyperi-agent
// File:      crates/agent-core/src/service_metrics/pages.rs
// Purpose:   Finds the status page nginx's or Apache's config serves on this host
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Finds the status page nginx's or Apache's config serves on this host.
//!
//! Only a page the config names is asked for, over plain HTTP on a loopback address the server
//! listens on. A TLS listener's certificate is for its site and not for loopback.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use super::fetch::Page;
use crate::catalogue::conf::{Apache, Includes, Item, Passed, Reader, walk_blocks, words};
use crate::catalogue::probe::Probe;
use crate::discover::Missing;

/// The most pages tried for one service, each giving the same figures.
const MOST_PAGES: usize = 4;

/// An address a server listens on: none of its own for every one there is.
struct Listen {
    host: Option<String>,
    port: u16,
}

impl Listen {
    /// `80`, `*:80`, `127.0.0.1:80`, `[::1]:80`, `localhost:80` or an address alone, whose port
    /// is 80.
    fn parse(text: &str) -> Option<Self> {
        if let Ok(port) = text.parse() {
            return Some(Self { host: None, port });
        }
        let (host, port) = match text.rsplit_once(':') {
            // The colons of an address in brackets are its own.
            Some((host, port)) if !port.ends_with(']') => (host, port.parse().ok()?),
            _ => (text, 80),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        Some(Self {
            host: (host != "*").then(|| host.to_owned()),
            port,
        })
    }

    /// Where on loopback it can be reached, if it can.
    fn loopback(&self) -> Option<SocketAddr> {
        let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let ip = match self.host.as_deref() {
            None | Some("localhost") => v4,
            Some(host) => match host.parse::<IpAddr>().ok()? {
                ip if ip.is_loopback() => ip,
                ip if !ip.is_unspecified() => return None,
                IpAddr::V4(_) => v4,
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
            },
        };
        Some(SocketAddr::new(ip, self.port))
    }
}

/// Adds to `found` each page of `paths` at each address of `ats`, asked for as `host`, until
/// there are enough.
fn add(
    found: &mut Vec<Page>,
    ats: impl IntoIterator<Item = SocketAddr>,
    host: Option<&str>,
    paths: &[String],
) {
    for at in ats {
        for path in paths {
            if found.len() >= MOST_PAGES {
                return;
            }
            let page = Page {
                at,
                host: host.map_or_else(|| at.to_string(), str::to_owned),
                path: path.replace(' ', "%20"),
            };
            if !found.contains(&page) {
                found.push(page);
            }
        }
    }
}

/// `found`, or that there is `none`, with the first file that wasn't read and can hold it.
fn or_why(found: Vec<Page>, passed: &Passed, none: &str) -> Result<Vec<Page>, Missing> {
    if !found.is_empty() {
        return Ok(found);
    }
    let unread = passed.refused.first().or_else(|| passed.notes.first());
    Err(Missing {
        why: unread.map_or_else(|| none.to_owned(), |why| format!("{none}: {why}")),
        is_sure: unread.is_none(),
        in_containers: false,
    })
}

/// One `server` block of nginx's.
#[derive(Default)]
struct Server {
    listens: Vec<Listen>,
    /// It has a `listen`, even if none the agent can use.
    listening: bool,
    name: Option<String>,
    paths: Vec<String>,
}

/// The `stub_status` pages of the nginx config at `config`.
pub fn nginx(probe: &dyn Probe, config: &Path) -> Result<Vec<Page>, Missing> {
    let mut servers: Vec<Server> = Vec::new();
    // The blocks around a statement, a location with its path when that is one to ask for.
    let mut around: Vec<Option<String>> = Vec::new();
    let mut in_server: Option<usize> = None;
    let passed = walk_blocks(
        probe,
        config,
        false,
        Includes::EachTime,
        &mut |node, context| {
            around.truncate(context.len());
            if in_server.is_some_and(|depth| context.len() <= depth) {
                in_server = None;
            }
            if node.block && node.name == "server" {
                servers.push(Server::default());
                in_server = Some(context.len());
            } else if in_server.is_some()
                && let Some(server) = servers.last_mut()
            {
                let args: Vec<&str> = node.args.iter().map(String::as_str).collect();
                match (node.name.as_str(), &args[..]) {
                    ("listen", [at, options @ ..]) => {
                        server.listening = true;
                        let plain = !(options.iter())
                            .any(|option| matches!(*option, "ssl" | "quic" | "proxy_protocol"));
                        if plain && !at.starts_with("unix:") {
                            server.listens.extend(Listen::parse(at));
                        }
                    }
                    ("server_name", names) => {
                        let real = |name: &&&str| {
                            !name.is_empty() && **name != "_" && !name.contains(['*', '~', '$'])
                        };
                        let usable = || names.iter().find(real).map(|name| (*name).to_owned());
                        server.name = server.name.take().or_else(usable);
                    }
                    ("stub_status", _) => {
                        let within = around.iter().rev().find(|path| path.is_some());
                        let path = within.cloned().flatten().unwrap_or_else(|| "/".into());
                        // A location with a pattern has no one path.
                        if !path.is_empty() {
                            server.paths.push(path);
                        }
                    }
                    _ => {}
                }
            }
            if node.block {
                around.push((node.name == "location").then(|| location(&node.args)));
            }
        },
    );
    let everywhere = [Listen {
        host: None,
        port: 80,
    }];
    let mut found = Vec::new();
    // A file that wasn't read can hold the `listen` a server seems to lack.
    let is_whole = passed.refused.is_empty() && passed.notes.is_empty();
    for server in (servers.iter()).filter(|server| server.listening || is_whole) {
        let listens = if server.listening {
            &server.listens[..]
        } else {
            &everywhere[..]
        };
        let ats = listens.iter().filter_map(Listen::loopback);
        add(&mut found, ats, server.name.as_deref(), &server.paths);
    }
    let none = "its config serves no stub_status page on a plain loopback address";
    or_why(found, &passed, none)
}

/// The path to ask a `location` for, empty when it has a pattern or a name in place of one.
fn location(args: &[String]) -> String {
    let path = match args {
        // `=/path` is one word, and means the same as with a space.
        [path] => path.trim_start_matches("^~").trim_start_matches('='),
        [how, path] if how == "=" || how == "^~" => path,
        _ => return String::new(),
    };
    if path.starts_with('/') {
        path.to_owned()
    } else {
        String::new()
    }
}

/// An address a `<VirtualHost>` answers on: none of its own for any, and no port for any port.
struct Served {
    host: Option<String>,
    port: Option<u16>,
}

impl Served {
    /// `*:80`, `*`, `*:*`, `127.0.0.1:80` or `[::1]:80`.
    fn parse(text: &str) -> Option<Self> {
        let (host, port) = match text.rsplit_once(':') {
            Some((host, "*")) => (host, None),
            Some((host, port)) if !port.ends_with(']') => (host, Some(port.parse().ok()?)),
            _ => (text, None),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let any = matches!(host, "*" | "_default_");
        Some(Self {
            host: (!any).then(|| host.to_owned()),
            port,
        })
    }

    /// Where on loopback a connection to `listen` reaches this, if one does.
    fn at(&self, listen: &Listen) -> Option<SocketAddr> {
        let at = listen.loopback()?;
        if self.port.is_some_and(|port| port != at.port()) {
            return None;
        }
        match self.host.as_deref() {
            None | Some("localhost") => Some(at),
            Some(host) => {
                let ip = host.parse::<IpAddr>().ok()?;
                if ip.is_unspecified() || ip == at.ip() {
                    return Some(at);
                }
                // A listener on every address has this one too.
                let is_every = |on: &str| {
                    let on = on.trim_matches(['[', ']']).parse::<IpAddr>();
                    on.is_ok_and(|on| on.is_unspecified() && on.is_ipv4() == ip.is_ipv4())
                };
                (ip.is_loopback() && listen.host.as_deref().is_none_or(is_every))
                    .then(|| SocketAddr::new(ip, at.port()))
            }
        }
    }
}

/// One `<VirtualHost>` of Apache's, or its config outside them all.
#[derive(Default)]
struct Host {
    served: Vec<Served>,
    name: Option<String>,
    paths: Vec<String>,
}

/// The `server-status` pages of the Apache config at `config`.
pub fn apache(probe: &dyn Probe, config: &Path) -> Result<Vec<Page>, Missing> {
    let mut apache = Apache::new(probe, config);
    let mut reader = Reader::new(probe).each_time();
    let mut listens: Vec<Listen> = Vec::new();
    let mut hosts = vec![Host::default()];
    let mut virtual_host = false;
    let mut path: Option<String> = None;
    reader.settings(config, "#", &mut |_, line| {
        if let Some(section) = line.strip_prefix('<') {
            let args = words(&apache.filled(section.trim_end_matches('>')));
            let mut args = args.iter().map(String::as_str);
            match args
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .as_str()
            {
                "virtualhost" => {
                    hosts.push(Host {
                        served: args.filter_map(Served::parse).collect(),
                        ..Host::default()
                    });
                    virtual_host = true;
                }
                "/virtualhost" => virtual_host = false,
                "location" => {
                    path = args
                        .next()
                        .filter(|path| path.starts_with('/') && !path.contains(['*', '?', '[']))
                        .map(str::to_owned);
                }
                "/location" => path = None,
                _ => {}
            }
            return Item::Skip;
        }
        let item = apache.classify(line);
        if let Item::Setting(name, value) = &item {
            let args = words(value);
            let first = args.first().map_or("", String::as_str);
            let host = if virtual_host { hosts.len() - 1 } else { 0 };
            match name.to_ascii_lowercase().as_str() {
                "listen" => {
                    // With no protocol named, port 443 is TLS.
                    let tls = |listen: &Listen| {
                        let protocol = args.get(1).map(|name| name.eq_ignore_ascii_case("https"));
                        protocol.unwrap_or(listen.port == 443)
                    };
                    listens.extend(Listen::parse(first).filter(|listen| !tls(listen)));
                }
                // A url may stand in for a name.
                "servername" => {
                    let bare = first.rsplit_once("://").map_or(first, |(_, name)| name);
                    hosts[host].name = Some(bare.to_owned());
                }
                "sethandler" if first == "server-status" => {
                    hosts[host].paths.extend(path.clone());
                }
                _ => {}
            }
        }
        item
    });
    let mut found = Vec::new();
    for (n, host) in hosts.iter().enumerate() {
        let paths: Vec<String> = (host.paths.iter())
            .map(|path| format!("{path}?auto"))
            .collect();
        if n == 0 {
            // Outside a virtual host the page is every host's, so no name is needed.
            let ats = listens.iter().filter_map(Listen::loopback);
            add(&mut found, ats, None, &paths);
        } else {
            let ats = (listens.iter())
                .flat_map(|listen| host.served.iter().filter_map(|own| own.at(listen)));
            add(&mut found, ats, host.name.as_deref(), &paths);
        }
    }
    let mut passed = reader.passed;
    passed.refused.extend(apache.refused);
    let none = "its config serves no server-status page on a plain loopback address";
    or_why(found, &passed, none)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::catalogue::probe::Unread;

    /// A host of one config file, a snippet at `/etc/snippet`, and Debian's `envvars`.
    struct One(&'static str);

    impl Probe for One {
        fn exists(&self, path: &Path) -> bool {
            path != Path::new("/etc/gone")
        }

        fn read_text(&self, path: &Path) -> Result<String, Unread> {
            match path.to_str() {
                Some("/etc/web.conf") => Ok(self.0.to_owned()),
                Some("/etc/snippet") => Ok("location =/s { stub_status; }".into()),
                Some("/etc/status") => {
                    Ok("<Location /s>\nSetHandler server-status\n</Location>\n".into())
                }
                Some("/etc/envvars") => Ok("export STATUS_PORT=8082".into()),
                Some("/etc/private") => Err(Unread::Untrusted("anyone can write it".into())),
                _ => Err(Unread::Failed("not here".into())),
            }
        }

        fn list_dir(&self, _: &Path) -> Result<Vec<String>, String> {
            Err("not a folder".into())
        }

        fn trust_folder(&self, _: &Path) -> Result<(), String> {
            Ok(())
        }

        fn var(&self, _: &str) -> Option<String> {
            None
        }
    }

    type Find = fn(&dyn Probe, &Path) -> Result<Vec<Page>, Missing>;

    fn found(find: Find, config: &'static str) -> Vec<String> {
        find(&One(config), Path::new("/etc/web.conf"))
            .unwrap_or_default()
            .iter()
            .map(|page| format!("{} as {}", page.url(), page.host))
            .collect()
    }

    #[test]
    fn nginxs_page_is_the_one_its_config_serves_on_loopback() {
        for (config, want) in [
            (
                "http { server { listen 80; server_name _ *.x www.example.com; location = /basic_status { stub_status; allow 127.0.0.1; deny all; } } }",
                &["http://127.0.0.1:80/basic_status as www.example.com"][..],
            ),
            (
                "http { server { listen [::]:8080 default_server; listen 127.0.0.1:81; location /s { stub_status on; } } }",
                &[
                    "http://[::1]:8080/s as [::1]:8080",
                    "http://127.0.0.1:81/s as 127.0.0.1:81",
                ],
            ),
            // The server before it isn't the one that serves it.
            (
                "http { server { listen 80; server_name a; } server { listen localhost:90; server_name b; location /s { stub_status; } } }",
                &["http://127.0.0.1:90/s as b"],
            ),
            (
                "http { server { location /s { stub_status; } } }",
                &["http://127.0.0.1:80/s as 127.0.0.1:80"],
            ),
            (
                "http { server { listen 80; stub_status; } }",
                &["http://127.0.0.1:80/ as 127.0.0.1:80"],
            ),
            (
                "http { server { listen 443 ssl; listen unix:/run/n.sock; listen 10.0.0.1:80; location /s { stub_status; } } }",
                &[],
            ),
            (
                "http { server { listen 80; location ~ ^/s { stub_status; } location @s { stub_status; } } }",
                &[],
            ),
            ("http { server { listen 80; } }", &[]),
            (
                "http { server { listen 80; location '/s 1' { stub_status; } } }",
                &["http://127.0.0.1:80/s%201 as 127.0.0.1:80"],
            ),
            // The file that wasn't read can hold its `listen`.
            (
                "http { server { include private; location /s { stub_status; } } }",
                &[],
            ),
            (
                "http { server { include gone; location /s { stub_status; } } }",
                &[],
            ),
            // Each server has what it includes, and its first name.
            (
                "http { server { listen 80; server_name a; server_name b; include snippet; } server { listen 81; server_name c; include snippet; } }",
                &["http://127.0.0.1:80/s as a", "http://127.0.0.1:81/s as c"],
            ),
        ] {
            assert_eq!(found(nginx, config), want, "{config}");
        }
    }

    #[test]
    fn apaches_page_is_the_one_its_config_serves_on_loopback() {
        for (config, want) in [
            (
                "Listen 80\n<IfModule ssl_module>\nListen 443\n</IfModule>\nListen 8443 https\n<IfModule mod_status.c>\n<Location /server-status>\nSetHandler server-status\nRequire local\n</Location>\n</IfModule>\n",
                &["http://127.0.0.1:80/server-status?auto as 127.0.0.1:80"][..],
            ),
            (
                "Listen 80\nListen 127.0.0.1:8081\n<VirtualHost *:80>\nServerName shop\n</VirtualHost>\n<VirtualHost 127.0.0.1:8081>\nServerName http://status.example.com\n<Location \"/st\">\nSetHandler \"server-status\"\n</Location>\n</VirtualHost>\n",
                &["http://127.0.0.1:8081/st?auto as status.example.com"],
            ),
            (
                "Listen 80\n<Location /x>\nSetHandler server-info\n</Location>\nSetHandler server-status\n",
                &[],
            ),
            (
                "Listen 10.0.0.1:80\n<Location /server-status>\nSetHandler server-status\n</Location>\n",
                &[],
            ),
            (
                "Listen 127.0.0.1:443 http\n<Location /s>\nSetHandler server-status\n</Location>\n",
                &["http://127.0.0.1:443/s?auto as 127.0.0.1:443"],
            ),
            // The virtual host of another address has the port alone.
            (
                "Listen 80\n<VirtualHost 10.0.0.1:80>\n<Location /s>\nSetHandler server-status\n</Location>\n</VirtualHost>\n",
                &[],
            ),
            (
                "Listen 80\nListen ${STATUS_PORT}\n<VirtualHost *:${STATUS_PORT}>\nServerName a\n<Location /s>\nSetHandler server-status\n</Location>\n</VirtualHost>\n<VirtualHost [::1]>\n<Location /t>\nSetHandler server-status\n</Location>\n</VirtualHost>\n",
                &[
                    "http://127.0.0.1:8082/s?auto as a",
                    "http://[::1]:80/t?auto as [::1]:80",
                    "http://[::1]:8082/t?auto as [::1]:8082",
                ],
            ),
            // A listener on every address by its own name is no different.
            (
                "Listen 0.0.0.0:8080\n<VirtualHost 127.0.0.2:8080>\n<Location /s>\nSetHandler server-status\n</Location>\n</VirtualHost>\n",
                &["http://127.0.0.2:8080/s?auto as 127.0.0.2:8080"],
            ),
            // One file in two virtual hosts is in both, so the first being TLS hides nothing.
            (
                "Listen 80\nListen 443\n<VirtualHost *:443>\nServerName a\nInclude /etc/status\n</VirtualHost>\n<VirtualHost *:80>\nServerName b\nInclude /etc/status\n</VirtualHost>\n",
                &["http://127.0.0.1:80/s?auto as b"],
            ),
            (
                "Listen 80\n<VirtualHost *:*>\nServerName a\n<Location /s>\nSetHandler server-status\n</Location>\n</VirtualHost>\n",
                &["http://127.0.0.1:80/s?auto as a"],
            ),
        ] {
            assert_eq!(found(apache, config), want, "{config}");
        }
    }

    #[test]
    fn a_config_with_no_page_says_what_is_missing() {
        for (find, want) in [(nginx as Find, "stub_status"), (apache, "server-status")] {
            let none = find(&One(""), Path::new("/etc/web.conf")).unwrap_err();
            assert!(none.why.contains(want) && none.is_sure, "{none:?}");
        }
        // The file it wasn't allowed to read can hold it.
        for (find, config) in [
            (nginx as Find, "include private;"),
            (apache, "Include private"),
        ] {
            let Missing { why, is_sure, .. } =
                find(&One(config), Path::new("/etc/web.conf")).unwrap_err();
            assert!(!is_sure, "a file of it wasn't read");
            assert!(
                why.contains("/etc/private") && why.contains("anyone"),
                "{why}"
            );
        }
    }
}
