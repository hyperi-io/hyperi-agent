// Project:   hyperi-agent
// File:      crates/agent-linux/src/processes.rs
// Purpose:   Whether a program runs on this host, outside every container
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Whether a program runs on this host, outside every container.

use std::path::Path;

/// Whether root or one of `owners` runs a process of one of `names` in the host's own process
/// namespace. Any user can give a process any name.
#[must_use]
pub fn is_running(names: &[String], owners: &[String]) -> bool {
    // A comment there can hold any byte.
    let accounts = std::fs::read("/etc/passwd").unwrap_or_default();
    let accounts = String::from_utf8_lossy(&accounts);
    runs_in(Path::new("/proc"), names, &ids(&accounts, owners))
}

/// Root's number and those `/etc/passwd` gives `owners`.
fn ids<'a>(accounts: &'a str, owners: &[String]) -> Vec<&'a str> {
    let id = |line: &'a str| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        owners
            .iter()
            .any(|owner| owner == name)
            .then(|| fields.nth(1))?
    };
    accounts.lines().filter_map(id).chain(["0"]).collect()
}

fn runs_in(proc: &Path, names: &[String], owners: &[&str]) -> bool {
    let Ok(entries) = std::fs::read_dir(proc) else {
        return false;
    };
    entries.filter_map(Result::ok).any(|entry| {
        let is_process = entry
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit);
        is_process
            && std::fs::read_to_string(entry.path().join("status"))
                .is_ok_and(|status| is_own(&status, names, owners))
    })
}

/// Whether a live process is one of `names` that one of `owners` started, with no number of its
/// own in a namespace inside this one, as a container's has. All of it is from one read, as the
/// number of a process is used again.
fn is_own(status: &str, names: &[String], owners: &[&str]) -> bool {
    let field = |name| (status.lines()).find_map(|line| line.strip_prefix(name).map(str::trim));
    // A name can start with a space.
    let name = (status.lines()).find_map(|line| line.strip_prefix("Name:\t"));
    let is_named = name.is_some_and(|name| names.iter().any(|one| one == name));
    let is_dead = field("State:").is_some_and(|state| state.starts_with(['Z', 'X']));
    let user = field("Uid:").and_then(|ids| ids.split_whitespace().next());
    let numbers = field("NSpid:").map_or(1, |numbers| numbers.split_whitespace().count());
    is_named && !is_dead && numbers == 1 && user.is_some_and(|user| owners.contains(&user))
}

#[cfg(test)]
mod tests {
    use agent_core::platform::Platform;

    use super::*;
    use crate::LinuxPlatform;

    #[test]
    fn the_platform_looks_for_a_program_of_the_owner_it_is_given() {
        let read = |path| std::fs::read_to_string(path).unwrap();
        let name = read("/proc/self/comm").trim_end().to_owned();
        let status = read("/proc/self/status");
        let user = status.lines().find_map(|line| line.strip_prefix("Uid:"));
        let user = user.unwrap().split_whitespace().next().unwrap();
        let accounts = read("/etc/passwd");
        let own = (accounts
            .lines()
            .map(|line| line.split(':').collect::<Vec<_>>()))
        .find(|fields| fields.get(2) == Some(&user));
        let owners: Vec<String> = own.iter().map(|fields| fields[0].to_owned()).collect();
        // A container can run a test as an account it has no name for, and root always counts.
        let is_known = !owners.is_empty() || user == "0";
        let names = ["no-such-name".to_owned(), name];
        assert_eq!(LinuxPlatform.is_running(&names, &owners), is_known);
        assert!(!LinuxPlatform.is_running(&names[..1], &owners));
    }

    #[test]
    fn a_program_counts_outside_a_container_by_its_whole_name_and_who_runs_it() {
        let proc = tempfile::tempdir().unwrap();
        let add = |entry: &str, comm: &str, status: &str| {
            let dir = proc.path().join(entry);
            std::fs::create_dir(&dir).unwrap();
            let status = format!("Name:\t{comm}\n{status}");
            std::fs::write(dir.join("status"), status).unwrap();
        };
        let accounts = "root:x:0:0::/root:/bin/sh\npostgres:x:26:26::/var/lib/pgsql:/bin/sh\n";
        let owners = ids(accounts, &["postgres".to_owned(), "gone".to_owned()]);
        assert_eq!(owners, ["26", "0"]);
        let uid = |id: u32| format!("Uid:\t{id}\t0\t0\t0\n");
        add("10", "postgres", &(uid(26) + "NSpid:\t10\n"));
        add("20", "nginx", &(uid(0) + "NSpid:\t20\t1\n"));
        add("21", "nginx", &(uid(1000) + "NSpid:\t21\n"));
        add("30", "httpd-old", &(uid(0) + "NSpid:\t30\n"));
        // A kernel before 4.1 has no such line.
        add("40", "haproxy", &uid(0));
        add(
            "50",
            "mysqld",
            &("State:\tZ (zombie)\n".to_owned() + &uid(0)),
        );
        add(
            "51",
            "named",
            &("State:\tS (sleeping)\n".to_owned() + &uid(0)),
        );
        add("60", " mariadbd", &uid(0));
        add("self", "apache2", &uid(0));
        for (name, runs) in [
            ("postgres", true),
            ("nginx", false),
            ("httpd", false),
            ("haproxy", true),
            ("mysqld", false),
            ("named", true),
            ("mariadbd", false),
            ("apache2", false),
        ] {
            let given = runs_in(proc.path(), &[name.to_owned()], &owners);
            assert_eq!(given, runs, "{name}");
        }
        assert!(!runs_in(
            &proc.path().join("none"),
            &["postgres".to_owned()],
            &owners
        ));
    }
}
