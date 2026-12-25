// Project:   hyperi-agent
// File:      crates/agent-linux/src/processes.rs
// Purpose:   Whether a program runs on this host, outside every container
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Whether a program runs on this host, outside every container.

use std::path::Path;

/// Whether a process of one of `names` runs in the host's own process namespace.
#[must_use]
pub fn is_running(names: &[String]) -> bool {
    runs_in(Path::new("/proc"), names)
}

fn runs_in(proc: &Path, names: &[String]) -> bool {
    let Ok(entries) = std::fs::read_dir(proc) else {
        return false;
    };
    entries.filter_map(Result::ok).any(|entry| {
        let is_process = entry
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit);
        let read = |file| std::fs::read_to_string(entry.path().join(file)).unwrap_or_default();
        is_process
            && names.iter().any(|name| read("comm").trim_end() == name)
            && !is_nested(&read("status"))
    })
}

/// Whether a process has a number of its own in a namespace inside this one, as a container's has.
fn is_nested(status: &str) -> bool {
    let numbers = status.lines().find_map(|line| line.strip_prefix("NSpid:"));
    numbers.is_some_and(|numbers| numbers.split_whitespace().count() > 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_counts_only_outside_a_container_and_under_its_whole_name() {
        let proc = tempfile::tempdir().unwrap();
        let add = |entry: &str, comm: &str, status: &str| {
            let dir = proc.path().join(entry);
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
            std::fs::write(dir.join("status"), status).unwrap();
        };
        add("10", "postgres", "Name:\tpostgres\nNSpid:\t10\n");
        add("20", "nginx", "Name:\tnginx\nNSpid:\t20\t1\n");
        add("30", "httpd-old", "Name:\thttpd-old\nNSpid:\t30\n");
        // A kernel before 4.1 has no such line.
        add("40", "haproxy", "Name:\thaproxy\n");
        add("self", "apache2", "Name:\tapache2\nNSpid:\t50\n");
        for (name, runs) in [
            ("postgres", true),
            ("nginx", false),
            ("httpd", false),
            ("haproxy", true),
            ("apache2", false),
        ] {
            assert_eq!(runs_in(proc.path(), &[name.to_owned()]), runs, "{name}");
        }
        assert!(!runs_in(
            &proc.path().join("none"),
            &["postgres".to_owned()]
        ));
    }
}
