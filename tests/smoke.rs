// Project:   hyperi-agent
// File:      tests/smoke.rs
// Purpose:   The built binary starts, checks a config, and ships a line
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Smoke tests against the built binary.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers: a failure is the test failing"
)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// Seconds a test waits for the agent to do something. A debug build takes 8 to 10 s to ship its
/// first line on a loaded host.
const WAIT: u64 = 60;

/// The agent with none of the settings a developer's shell can hold, which would change its answers.
fn program() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_hyperi-agent"));
    for name in [
        "LOG_FORMAT",
        "LOG_LEVEL",
        "RUST_LOG",
        "APP_ENV",
        "ENVIRONMENT",
        "ENV",
    ] {
        command.env_remove(name);
    }
    for (name, _) in std::env::vars_os() {
        let text = name.to_string_lossy().to_ascii_uppercase();
        if text.starts_with("HYPERI_AGENT_") {
            command.env_remove(name);
        }
    }
    command
}

fn agent(args: &[&str]) -> Output {
    program().args(args).output().expect("the binary runs")
}

/// `run` on `config`, logging to `agent.stderr` in `dir`. On Windows an agent whose config is
/// refused runs the copy an earlier one kept under `ProgramData`, so each test has its own.
fn start_agent(dir: &Path, config: &str) -> Started {
    let child = program()
        .args(["run", "--config", config])
        .env("ProgramData", dir)
        .stdout(Stdio::null())
        .stderr(fs::File::create(dir.join("agent.stderr")).unwrap())
        .spawn()
        .unwrap();
    Started(child)
}

/// An agent that ends with the test, however the test ends.
struct Started(std::process::Child);

impl std::ops::Deref for Started {
    type Target = std::process::Child;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for Started {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for Started {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn write_config(dir: &Path, sources: &str) -> String {
    let config = dir.join("agent.yaml");
    let text = format!(
        "state_dir: '{state}'\nsources:\n{sources}sink:\n  type: file\n  path: '{out}'\n",
        state = dir.join("state").display(),
        out = dir.join("out.ndjson").display(),
    );
    fs::write(&config, text).unwrap();
    config.display().to_string()
}

/// `identity: native`, as Windows fingerprints by default and waits for 1024 bytes.
fn file_source(dir: &Path) -> String {
    source_with_identity(dir, "native")
}

fn source_with_identity(dir: &Path, identity: &str) -> String {
    format!(
        "  - type: file\n    name: logs\n    start: oldest\n    poll_ms: 20\n    identity: {identity}\n    \
         paths: ['{}']\n",
        dir.join("*.log").display()
    )
}

#[test]
fn binary_reports_its_version() {
    let output = agent(&["--version"]);
    assert!(output.status.success(), "exit status {}", output.status);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout.trim(),
        format!("hyperi-agent {}", agent_core::VERSION)
    );
}

#[test]
fn binary_refuses_an_unknown_argument() {
    let output = agent(&["--no-such-flag"]);
    assert_eq!(output.status.code(), Some(2), "{}", output.status);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--no-such-flag"), "{stderr}");
}

/// On another machine's disk, where whoever broke in may have picked an account's name.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn secrets_list_names_the_files_of_another_system_and_the_homes_it_left_out() {
    use std::os::unix::fs::MetadataExt as _;

    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let root = dir.path().canonicalize().unwrap();
    let home = root.join("srv/ann");
    fs::create_dir_all(home.join("app")).unwrap();
    fs::create_dir(root.join("etc")).unwrap();
    let uid = home.metadata().unwrap().uid();
    let passwd = format!(
        "an\x1b[2Jn:x:{uid}:{uid}::/srv/ann:/bin/sh\nbob:x:70:70::/srv/bob:/bin/sh\n\
         cat:x:71:71::/usr/cat/home:/bin/sh\ndan:x:72:72::/srv/dan:/bin/sh\n"
    );
    fs::write(root.join("etc/passwd"), passwd).unwrap();
    std::os::unix::fs::symlink("/usr", root.join("srv/dan")).unwrap();
    fs::create_dir(root.join("usr")).unwrap();
    let allow = |at: &Path, mode| {
        fs::set_permissions(at, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    };
    for folder in ["srv", "srv/ann", "srv/ann/app"] {
        allow(&root.join(folder), 0o755);
    }
    let token = concat!("T=ghp_", "R2b9Kq7LmX4vT8zW1nY6pC3sD5fG0hJ2kQ9w");
    fs::write(home.join("app/.env"), token).unwrap();
    allow(&home.join("app/.env"), 0o644);
    let list = |root: &Path| agent(&["secrets", "list", "--root", root.to_str().unwrap()]);
    let output = list(&root);
    assert!(output.status.success(), "{output:?}");
    let file = home.join("app/.env");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines[1..],
        [
            &*format!(
                "others\tfolder\tan\\u{{1b}}[2Jn\tgithub-pat\t{}",
                file.display()
            ),
            "not looked through: /srv/dan: system folder",
        ],
        "{stdout}"
    );
    assert!(!stdout.contains("ghp_"));

    let empty = root.join("usr");
    let stdout = list(&empty).stdout;
    let stdout = String::from_utf8_lossy(&stdout);
    assert!(stdout.contains("no home was found under"), "{stdout}");
    assert!(!list(&root.join("typo")).status.success());
    let both = agent(&["secrets", "list", "--root", "/mnt", "--config", "x.yaml"]);
    assert_eq!(both.status.code(), Some(2));
    // The count's own command takes a request, which this has none of.
    let count = agent(&[agent_core::secret_files::HELPER]);
    assert_eq!(count.status.code(), Some(1), "{count:?}");
}

#[test]
fn a_command_whose_reader_stops_early_ends_without_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), &file_source(dir.path()));
    let commands: [&[&str]; 3] = [
        &["services", "list"],
        &["services", "show", "nginx"],
        &["validate", "--config", &config, "--explain"],
    ];
    for args in commands {
        let mut child = program()
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stdout.take());
        let output = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && !stderr.contains("panicked"),
            "{args:?}: {}: {stderr}",
            output.status
        );
    }
}

#[test]
fn services_lists_the_catalogue_and_shows_a_site_definition_that_replaces_a_built_in() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(
        dir.path(),
        "  - type: file\n    name: logs\n    paths: ['/x/*.log']\n",
    );
    let site = dir.path().join("services.d");
    fs::create_dir(&site).unwrap();
    let definition = "# ours\nid: nginx\nname: nginx (site)\nos: linux\ninstalled: [{ unit: nginx.service }]\nlogs:\n  - part: app\n    file: /srv/nginx/*.log\n";
    fs::write(site.join("nginx.yaml"), definition).unwrap();

    let output = agent(&["services", "list", "--config", &config]);
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let nginx = text
        .lines()
        .find(|l| l.starts_with("nginx\t"))
        .unwrap_or_default();
    assert!(
        nginx.contains("nginx (site)") && nginx.contains("services.d"),
        "{text}"
    );
    assert!(
        nginx.contains("replacing the one built in from catalogue/linux/nginx.yaml"),
        "{text}"
    );
    assert!(
        text.lines().any(|l| l.starts_with("iis\twindows\t")),
        "{text}"
    );

    let output = agent(&["services", "show", "nginx", "--config", &config]);
    assert_eq!(String::from_utf8_lossy(&output.stdout), definition);

    for os in ["linux", "windows"] {
        let output = agent(&["services", "show", "docker", "--os", os]);
        let text = String::from_utf8_lossy(&output.stdout);
        let os = format!("os: {os}");
        assert!(text.lines().any(|line| line == "id: docker"), "{text}");
        assert!(text.lines().any(|line| line == os), "{text}");
    }

    let output = agent(&["services", "show", "nginx", "--os", "windows"]);
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(text.contains("no service `nginx` for windows"), "{text}");

    let output = agent(&["services", "show", "no-such", "--config", &config]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("no service `no-such`"));
}

#[test]
fn validate_and_services_print_nothing_to_stderr_on_a_good_config() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), &file_source(dir.path()));
    for args in [
        vec!["validate", "--config", config.as_str()],
        vec!["validate", "--explain", "--config", config.as_str()],
        vec!["services", "list", "--config", config.as_str()],
    ] {
        // The log settings are removed, so the run reads the same on every host: no APP_ENV,
        // and no level set by the operator.
        let output = program().args(&args).output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?}: {stderr}");
        assert!(stderr.is_empty(), "{args:?} wrote to stderr: {stderr}");
    }
}

#[test]
fn the_log_settings_of_the_environment_are_read_and_a_wrong_format_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), &file_source(dir.path()));
    let output = program()
        .args(["validate", "--config", config.as_str()])
        .env("LOG_LEVEL", "warn")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(!stderr.contains("none of APP_ENV"), "{stderr}");

    for (format, warned) in [
        ("yaml", true),
        ("json", false),
        (" text ", false),
        ("", false),
    ] {
        let output = program()
            .args(["validate", "--config", config.as_str()])
            .env("LOG_FORMAT", format)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        let said = stderr.contains("LOG_FORMAT is ignored");
        assert_eq!(said, warned, "`{format}`: {stderr}");
    }
}

#[test]
fn validate_accepts_a_good_config_and_names_the_problem_in_a_bad_one() {
    let dir = tempfile::tempdir().unwrap();
    let good = write_config(dir.path(), &file_source(dir.path()));
    let output = agent(&["validate", "--config", &good]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("ok, 1 sources, plus a heartbeat every 300s"),
        "the count leaves out what runs: {stdout}"
    );

    // An environment variable overrides the file, nested by `__`, and --explain names it.
    for name in [
        "HYPERI_AGENT__PIPELINE__HEARTBEAT_SECS",
        "HYPERI_AGENT_PIPELINE__HEARTBEAT_SECS",
        "hyperi_agent__pipeline__heartbeat_secs",
        "hyperi_agent_pipeline__heartbeat_secs",
    ] {
        let output = program()
            .args(["validate", "--explain", "--config", &good])
            .env(name, "7")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("plus a heartbeat every 7s")
                && stdout.contains("config: pipeline.heartbeat_secs from the environment"),
            "{name}: {stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let moved = dir.path().join("moved").display().to_string();
    let output = program()
        .args(["validate", "--explain", "--config", &good])
        .env("HYPERI_AGENT_STATE_DIR", &moved)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("config: state_dir from the environment"),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // An override, as from policy, may switch the sink's type over the file's own sink.
    let output = program()
        .args(["validate", "--explain", "--config", &good])
        .env("HYPERI_AGENT__SINK__TYPE", "http")
        .env(
            "HYPERI_AGENT__SINK__ENDPOINTS",
            r#"[{url="https://intake.example.com/v1/events"}]"#,
        )
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("config: sink.type from the environment"),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let typo = dir.path().join("typo.yaml");
    fs::write(
        &typo,
        fs::read_to_string(&good)
            .unwrap()
            .replace("poll_ms", "pol_ms"),
    )
    .unwrap();
    let output = agent(&["validate", "--config", &typo.display().to_string()]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("pol_ms"));

    // With no file, policy or the environment that sets a sink is the whole config.
    let absent = dir.path().join("absent.yaml").display().to_string();
    let output = program()
        .args(["validate", "--explain", "--config", &absent])
        .env("HYPERI_AGENT__STATE_DIR", dir.path().join("state"))
        .env(
            "HYPERI_AGENT__SOURCES",
            // The value is read as TOML, where a Windows path's `\` starts an escape.
            format!(
                r#"[{{type="file",name="logs",paths=["{}"]}}]"#,
                dir.path()
                    .join("*.log")
                    .display()
                    .to_string()
                    .replace('\\', r"\\")
            ),
        )
        .env("HYPERI_AGENT__SINK__TYPE", "file")
        .env("HYPERI_AGENT__SINK__PATH", dir.path().join("out.ndjson"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("config: sink.type from the environment"),
        "{stdout}{stderr}"
    );
    // Only keys the environment set are named, and scalo's readers have the cascade.
    let named: Vec<&str> = stdout
        .lines()
        .filter(|l| l.starts_with("config:"))
        .collect();
    assert_eq!(named.len(), 4, "{named:?}");
    assert!(
        !stderr.contains("config cascade not initialised"),
        "{stderr}"
    );
    let output = agent(&["validate", "--config", &absent]);
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains(": : "),
        "an error with no key names none"
    );
    assert!(
        !output.status.success(),
        "no file and no sink from policy is still an error"
    );

    // The file's own sink is still held to its type's keys.
    fs::write(
        &typo,
        fs::read_to_string(&good).unwrap() + "  max_byte: 10\n",
    )
    .unwrap();
    let output = agent(&["validate", "--config", &typo.display().to_string()]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && stderr.contains("sink.max_byte"),
        "{stderr}"
    );

    // So is a sink key from policy or the environment, over a file or with none.
    for config in [&good, &absent] {
        let output = program()
            .args(["validate", "--config", config.as_str()])
            .env("HYPERI_AGENT__STATE_DIR", dir.path().join("state"))
            .env("HYPERI_AGENT__SINK__TYPE", "file")
            .env("HYPERI_AGENT__SINK__PATH", dir.path().join("out.ndjson"))
            .env("HYPERI_AGENT__SINK__GZIPP", "true")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && stderr.contains("sink.gzipp"),
            "{config}: {stderr}"
        );
    }
}

/// Config, environment, accepted, what stderr says.
type ValidateCase<'a> = (&'a str, Vec<(&'a str, &'a str)>, bool, &'a str);

#[test]
fn validate_warns_of_a_setting_that_does_nothing_and_never_prints_a_refused_value() {
    let dir = tempfile::tempdir().unwrap();
    let good = write_config(dir.path(), &file_source(dir.path()));
    let edited = |name: &str, edit: &dyn Fn(&str) -> String| {
        let path = dir.path().join(name);
        fs::write(&path, edit(&fs::read_to_string(&good).unwrap())).unwrap();
        path.display().to_string()
    };
    let glob = dir.path().join("*.log").display().to_string();
    let relative = edited("relative.yaml", &|text| text.replace(&glob, "logs/*.log"));
    let retired = edited("retired.yaml", &|text| format!("tls: {{ a: 1 }}\n{text}"));
    let auth = edited("auth.yaml", &|text| {
        let head = text.split("sink:").next().unwrap();
        format!(
            "{head}sink:\n  type: http\n  endpoints: [{{ url: 'https://h.example/x', auth: {{ type: bearer, token: 12345678 }} }}]\n"
        )
    });
    let absent = dir.path().join("absent.yaml").display().to_string();
    let hidden = Path::new(&good).join("agent.yaml").display().to_string();
    let state = dir.path().join("state").display().to_string();
    let out = dir.path().join("out.ndjson").display().to_string();
    let policy_only = [
        ("HYPERI_AGENT__STATE_DIR", state.as_str()),
        ("HYPERI_AGENT__SINK__TYPE", "file"),
        ("HYPERI_AGENT__SINK__PATH", out.as_str()),
        (
            "HYPERI_AGENT__SOURCES",
            r#"[{type="file",name="logs",paths=["/x/*.log"]}]"#,
        ),
    ];
    let secret = "S3cretValue";
    let bearer = format!("Bearer {secret}");
    // (config, environment, accepted, what stderr says)
    let cases: [ValidateCase<'_>; 17] = [
        (
            &relative,
            vec![],
            true,
            "sources[0].paths[0]: `logs/*.log` is relative",
        ),
        (&retired, vec![], false, "tls: retired"),
        (
            &retired,
            vec![("HYPERI_AGENT__PIPELINE__HEARTBEAT_SECS", "7")],
            true,
            "tls: retired",
        ),
        (
            &absent,
            vec![("HYPERI_AGENT__SPOOOL__ENABLED", "true")],
            true,
            "spoool: the agent has no such section",
        ),
        (&absent, vec![("HYPERI_AGENT__AGENT__ID", "0123")], true, ""),
        // A file in the folder's place can't be looked into, as a folder closed to the agent.
        (
            &hidden,
            vec![],
            true,
            if cfg!(unix) {
                "policy and the environment are the whole config"
            } else {
                ""
            },
        ),
        // Variables of the installer's, not settings.
        (
            &good,
            vec![("HYPERI_AGENT_URL", "https://h.example")],
            true,
            "",
        ),
        (
            &good,
            vec![("HYPERI_AGENT__SINK__GZIPP", "true")],
            false,
            "gzipp",
        ),
        (
            &good,
            vec![("hyperi_agent__sink__gzipp", "true")],
            false,
            "gzipp",
        ),
        (
            &good,
            vec![("HYPERI_AGENT_SINK__GZIPP", "true")],
            true,
            "sink.gzipp: set in the environment and ignored",
        ),
        (
            &good,
            vec![("HYPERI_AGENT_STATE_DIR", state.as_str())],
            true,
            "write it HYPERI_AGENT__STATE_DIR",
        ),
        // One `_` sets a value over a config file, and warns.
        (
            &good,
            vec![("hyperi_agent_state_dir", state.as_str())],
            true,
            "write it HYPERI_AGENT__state_dir",
        ),
        (
            &good,
            vec![("HYPERI_AGENT_PIPELINE__HEARTBEAT_SECS", "soon")],
            false,
            "HEARTBEAT_SECS",
        ),
        (
            &good,
            vec![("HYPERI_AGENT_PIPELINE__HEARTBEAT_SECS", "7")],
            true,
            "write it HYPERI_AGENT__PIPELINE__HEARTBEAT_SECS",
        ),
        (
            &absent,
            vec![
                ("HYPERI_AGENT__SINK__TYPE", "http"),
                (
                    "HYPERI_AGENT__SINK__ENDPOINTS",
                    r#"[{url="https://h.example/x"}]"#,
                ),
                ("HYPERI_AGENT__SINK__HEADERS", &bearer),
                // An empty variable is unset, so the file sink's path is gone.
                ("HYPERI_AGENT__SINK__PATH", ""),
            ],
            false,
            "found a string, expected a map",
        ),
        (
            &good,
            vec![("HYPERI_AGENT__AGENT__TAGS", secret)],
            false,
            "found a string",
        ),
        (&auth, vec![], false, "found integer, expected a string"),
    ];
    for (config, env, accepted, says) in cases {
        let (base, explain) = if config == absent || config == hidden {
            (&policy_only[..], Some("--explain"))
        } else {
            (&[][..], None)
        };
        let output = program()
            .args(["validate", "--config", config])
            .args(explain)
            .envs(base.iter().copied())
            .envs(env.iter().copied())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), accepted, "{env:?}: {stderr}");
        assert!(
            stderr.contains(says),
            "{env:?}: wanted `{says}` in {stderr}"
        );
        assert!(
            !says.is_empty() || stderr.is_empty(),
            "{env:?} warned: {stderr}"
        );
        assert!(
            !stderr.contains(secret) && !stderr.contains("12345678"),
            "the refused value is printed: {stderr}"
        );
    }
}

#[test]
fn a_metrics_destination_from_policy_or_the_environment_is_held_to_the_otlp_keys() {
    let dir = tempfile::tempdir().unwrap();
    let good = write_config(dir.path(), &file_source(dir.path()));
    let validate = |env: &[(&str, &str)]| {
        program()
            .args(["validate", "--explain", "--config", &good])
            .envs(env.iter().copied())
            .output()
            .unwrap()
    };
    let endpoint = "HYPERI_AGENT__METRICS__OTLP__ENDPOINT";

    // A destination set from the environment is read, and --explain names its key.
    let output = validate(&[(endpoint, "https://collector.example:4317")]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success()
            && stdout.contains("config: metrics.otlp.endpoint from the environment"),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // `enabled` is read as a boolean from the environment: false is taken with a destination
    // set, and true with nowhere to send is refused.
    let enabled = "HYPERI_AGENT__METRICS__ENABLED";
    let output = validate(&[
        (enabled, "false"),
        (endpoint, "https://collector.example:4317"),
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("config: metrics.enabled from the environment"),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = validate(&[(enabled, "true")]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && stderr.contains("metrics.enabled"),
        "{stderr}"
    );

    // A key an OTLP section lacks, and a destination its checks refuse, are errors.
    let cases = [
        (
            vec![
                (endpoint, "https://collector.example:4317"),
                ("HYPERI_AGENT__METRICS__OTLP__PROTOCOLL", "http"),
            ],
            "metrics.otlp.protocoll",
        ),
        (
            vec![(endpoint, "http://collector.example:4317")],
            "metrics.otlp.endpoint",
        ),
        (vec![(endpoint, "not a url")], "metrics.otlp.endpoint"),
    ];
    for (env, needle) in cases {
        let output = validate(&env);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && stderr.contains(needle),
            "{env:?}: {stderr}"
        );
    }
}

#[test]
fn a_sites_checks_are_read_from_the_environment_as_policy_writes_them() {
    let dir = tempfile::tempdir().unwrap();
    // The file's own list is broken, so only a list that replaces it says nothing.
    let sources = file_source(dir.path()) + "checks: { site: [{ id: broken }] }\n";
    let config = write_config(dir.path(), &sources);
    let read = r#"read={package={name="openssl"}}"#;
    // (what the check wants, what the warning says).
    for (want, says) in [
        (r#"{at_least="3.0.13"}"#, ""),
        (
            r#"{matches=".*"}"#,
            "checks.site: nothing is checked, as check 1 is not valid",
        ),
    ] {
        let site = format!(r#"[{{id="site.openssl", title="OpenSSL", {read}, want={want}}}]"#);
        let output = program()
            .args(["validate", "--config", &config])
            .env("HYPERI_AGENT__CHECKS__SITE", &site)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{site}: {stderr}");
        assert!(stderr.contains(says), "{site}: {stderr}");
        assert_eq!(stderr.contains("checks.site"), !says.is_empty(), "{stderr}");
    }
}

#[cfg(not(windows))]
#[test]
fn explain_names_a_profile_with_nothing_for_this_os() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), &file_source(dir.path()));
    let text = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("profiles: [iis]\n{text}")).unwrap();
    let output = agent(&["validate", "--config", &config, "--explain"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("`iis` in profiles adds nothing to the agent on"),
        "{stdout}"
    );

    fs::write(&config, format!("discover: {{ services: all }}\n{text}")).unwrap();
    let output = agent(&["validate", "--config", &config, "--explain"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let wanted = if cfg!(target_os = "macos") {
        "discover: this build has no service catalogue for"
    } else {
        "skipped: "
    };
    assert!(stdout.contains(wanted), "{stdout}");
}

#[cfg(not(windows))]
#[test]
fn a_windows_only_source_is_refused_by_name_on_another_os() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(
        dir.path(),
        "  - type: windows_event_log\n    name: sec\n    channel: Security\n",
    );
    let output = agent(&["validate", "--config", &config]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("`sec`")
            && stderr.contains("needs windows")
            && stderr.contains("does not have"),
        "{stderr}"
    );
}

#[test]
fn a_journald_source_is_built_on_linux_and_refused_by_name_elsewhere() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(
        dir.path(),
        "  - type: journald\n    name: journal\n    units: [sshd]\n",
    );
    let output = agent(&["validate", "--config", &config]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !cfg!(target_os = "linux") {
        assert!(!output.status.success());
        assert!(
            stderr.contains("`journal`") && stderr.contains("needs linux"),
            "{stderr}"
        );
    } else if Command::new("journalctl")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
    {
        assert!(output.status.success(), "{stderr}");
    } else {
        assert!(
            !output.status.success() && stderr.contains("journalctl"),
            "{stderr}"
        );
    }
}

#[test]
fn run_ships_a_tailed_line_to_the_sink() {
    let dir = tempfile::tempdir().unwrap();
    // Split so secret scanners of this repo pass it over.
    let token = concat!("ghp_", "R2b9Kq7LmX4vT8zW1nY6pC3sD5fG0hJ2kQ9w");
    fs::write(
        dir.path().join("app.log"),
        format!("hello from the smoke test, pushed with {token}\n"),
    )
    .unwrap();
    let config = write_config(dir.path(), &file_source(dir.path()));
    let log = dir.path().join("agent.stderr");
    let mut child = start_agent(dir.path(), &config);

    let out = dir.path().join("out.ndjson");
    let until = Instant::now() + Duration::from_secs(WAIT);
    let mut shipped = String::new();
    while Instant::now() < until && !shipped.contains("hello from the smoke test") {
        shipped = fs::read_to_string(&out).unwrap_or_default();
        std::thread::sleep(Duration::from_millis(50));
    }
    let listening = listening_sockets(child.id());
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(
        shipped.contains("hello from the smoke test, pushed with [GITHUB_PAT_REDACTED]"),
        "the line never reached the sink scrubbed: {shipped}"
    );
    assert!(!shipped.contains(token), "the token was sent: {shipped}");
    assert!(
        listening.is_empty(),
        "a running agent opened a listening socket: {listening:?}"
    );
    let stderr = fs::read_to_string(&log).unwrap();
    assert!(
        !stderr.contains("config cascade not initialised"),
        "{stderr}"
    );
}

/// The `cursors.json` an agent leaves after shipping the first 40 lines of the log
/// [`stored_line`] makes. A change that can't read it raises the format.
const STORED_CURSORS: &str = include_str!("fixtures/cursors-format-1.json");

/// The labels a record gets survive the disk queue and the sink's own format, and the start record
/// says which ATT&CK release they come from.
#[test]
fn a_run_with_labels_on_ships_them_and_with_them_off_ships_none() {
    for on in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let config = write_config(dir.path(), &file_source(dir.path()));
        let rule = "[{ expression: 'event.message.contains(\"tunnel up\")', action: label, techniques: [T1133] }]";
        let text = fs::read_to_string(&config).unwrap();
        let labels = format!("attack_labels: {on}\nfilters: {rule}\nspool: {{ enabled: true }}\n");
        fs::write(&config, format!("{labels}{text}")).unwrap();
        fs::write(
            dir.path().join("a.log"),
            "Dec 26 02:00:50 web1 sudo[812]: alice : USER=root ; COMMAND=/bin/ls\nvpn: tunnel up\nlast line\n",
        )
        .unwrap();
        let sent = || fs::read_to_string(dir.path().join("out.ndjson")).unwrap_or_default();
        assert!(
            run_until(dir.path(), &config, || sent().contains("last line")),
            "{}",
            state_of(dir.path())
        );
        let out = sent();
        let record = |text: &str| -> serde_json::Value {
            let line = out.lines().find(|line| line.contains(text)).unwrap();
            serde_json::from_str(line).unwrap()
        };
        assert_eq!(
            record(r#""name":"start""#)["event"]
                .get("attack_version")
                .is_some(),
            on
        );
        let ids = |text: &str| record(text)["threat"]["technique"]["id"].clone();
        let want = |id: &str| {
            if on {
                serde_json::json!([id])
            } else {
                serde_json::Value::Null
            }
        };
        assert_eq!(ids("COMMAND="), want("T1548"));
        assert_eq!(ids("tunnel up"), want("T1133"));
        assert!(record("last line").get("threat").is_none());
    }
}

/// Line `i` of the log behind the fixture. The fingerprint stream id hashes its first 1024 bytes,
/// so the fixture holds only while these bytes stay as they are.
fn stored_line(i: usize) -> String {
    format!(
        "{i:03} fixture line for the upgrade test, long enough that the first ten fill the 1024 bytes a fingerprint hashes"
    )
}

/// The lines `range` names, each ended by a newline.
fn stored_log(range: std::ops::Range<usize>) -> String {
    let mut log = range.map(stored_line).collect::<Vec<_>>().join("\n");
    log.push('\n');
    log
}

fn stored_cursors(dir: &Path) -> Vec<serde_json::Value> {
    let file = dir.join("state").join("cursors").join("cursors.json");
    serde_json::from_str(&fs::read_to_string(file).unwrap_or_default()).unwrap_or_default()
}

/// How far the log's stream has read: the 8 bytes, little-endian, that open its `cursor_hex`.
fn stored_offset(dir: &Path) -> Option<u64> {
    let entries = stored_cursors(dir);
    let hex = entries.iter().find(|e| {
        e["stream"]
            .as_str()
            .is_some_and(|s| s.starts_with("file:logs:fp-"))
    })?["cursor_hex"]
        .as_str()?;
    Some(u64::from_str_radix(hex.get(..16)?, 16).ok()?.swap_bytes())
}

/// The numbers of the lines [`stored_line`] makes that the sink holds, in order.
fn shipped_numbers(dir: &Path) -> Vec<usize> {
    fs::read_to_string(dir.join("out.ndjson"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|r| r["source"]["type"] == "file")
        .filter_map(|r| r["event"]["message"].as_str()?.get(..3)?.parse().ok())
        .collect()
}

/// The numbers those records have in their stream, in order.
fn shipped_sequences(dir: &Path) -> Vec<u64> {
    fs::read_to_string(dir.join("out.ndjson"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|r| r["source"]["type"] == "file")
        .filter_map(|r| r["seq"].as_u64())
        .collect()
}

/// Runs the agent until `done` holds, then kills it as a crash would, and says whether `done`
/// held within [`WAIT`]. What the agent logged goes to `agent.stderr` in `dir`.
fn run_until(dir: &Path, config: &str, mut done: impl FnMut() -> bool) -> bool {
    let mut child = start_agent(dir, config);
    let until = Instant::now() + Duration::from_secs(WAIT);
    let mut reached = false;
    while Instant::now() < until && !reached {
        reached = done();
        std::thread::sleep(Duration::from_millis(50));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    reached
}

/// What a failed wait needs to be read from: the lines shipped, the cursors and the agent's log.
fn state_of(dir: &Path) -> String {
    format!(
        "shipped {:?}\nsink {}\ncursors {:?}\nlog {}",
        shipped_numbers(dir).len(),
        fs::read_to_string(dir.join("out.ndjson"))
            .unwrap_or_default()
            .chars()
            .take(600)
            .collect::<String>(),
        stored_cursors(dir),
        fs::read_to_string(dir.join("agent.stderr")).unwrap_or_default()
    )
}

#[test]
fn an_agent_resumes_from_stored_positions_and_numbers() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("app.log");
    let whole = stored_log(0..60);
    fs::write(&log, &whole).unwrap();
    let cursors = dir.path().join("state").join("cursors");
    fs::create_dir_all(&cursors).unwrap();
    fs::write(cursors.join("cursors.json"), STORED_CURSORS).unwrap();
    let config = write_config(dir.path(), &source_with_identity(dir.path(), "fingerprint"));

    let end = u64::try_from(whole.len()).unwrap();
    let reached = run_until(dir.path(), &config, || {
        shipped_numbers(dir.path()).len() >= 20 && stored_offset(dir.path()) == Some(end)
    });
    assert!(
        reached,
        "the agent did not read on from the stored cursor\n{}",
        state_of(dir.path())
    );
    assert_eq!(
        shipped_numbers(dir.path()),
        (40..60).collect::<Vec<_>>(),
        "each line after the stored cursor once, and none before it"
    );
    let state = dir.path().join("state");
    assert!(
        fs::read_to_string(state.join("instance-id")).is_ok_and(|id| !id.trim().is_empty()),
        "no install id was minted"
    );
    let entries = stored_cursors(dir.path());
    assert!(entries.iter().all(|e| e["format"] == 1), "{entries:?}");
    assert!(
        entries.iter().any(|e| e["stream"] == "agent:heartbeat"),
        "the heartbeat's cursor was dropped: {entries:?}"
    );

    let mut file = fs::OpenOptions::new().append(true).open(&log).unwrap();
    file.write_all(stored_log(60..65).as_bytes()).unwrap();
    drop(file);
    let end = fs::metadata(&log).unwrap().len();
    let reached = run_until(dir.path(), &config, || {
        shipped_numbers(dir.path()).len() >= 25 && stored_offset(dir.path()) == Some(end)
    });
    assert!(
        reached,
        "the second start did not ship the new lines\n{}",
        state_of(dir.path())
    );
    assert_eq!(
        shipped_numbers(dir.path()),
        (40..65).collect::<Vec<_>>(),
        "the restart repeated or skipped a line"
    );
    assert_eq!(
        shipped_sequences(dir.path()),
        (41..=65).collect::<Vec<_>>(),
        "the records are numbered on from the stored 40"
    );
}

#[test]
fn an_agent_refuses_a_cursor_file_from_a_newer_agent_and_leaves_it_alone() {
    let dir = tempfile::tempdir().unwrap();
    let whole = stored_log(0..60);
    fs::write(dir.path().join("app.log"), whole).unwrap();
    let mut entries: Vec<serde_json::Value> = serde_json::from_str(STORED_CURSORS).unwrap();
    for entry in &mut entries {
        entry["format"] = 2.into();
    }
    let newer = serde_json::to_string(&entries).unwrap();
    let cursors = dir.path().join("state").join("cursors");
    fs::create_dir_all(&cursors).unwrap();
    fs::write(cursors.join("cursors.json"), &newer).unwrap();
    let config = write_config(dir.path(), &source_with_identity(dir.path(), "fingerprint"));

    let mut child = start_agent(dir.path(), &config);
    let until = Instant::now() + Duration::from_secs(WAIT);
    let mut status = None;
    while Instant::now() < until && status.is_none() {
        status = child.try_wait().unwrap();
        std::thread::sleep(Duration::from_millis(50));
    }
    let Some(status) = status else {
        child.kill().unwrap();
        child.wait().unwrap();
        panic!(
            "the agent kept running over a cursor file it cannot read\n{}",
            state_of(dir.path())
        );
    };
    let stderr = fs::read_to_string(dir.path().join("agent.stderr")).unwrap();

    assert!(!status.success(), "exited {status}: {stderr}");
    assert!(
        stderr.contains("newer agent (cursor format 2)"),
        "the reason is not given: {stderr}"
    );
    assert!(
        shipped_numbers(dir.path()).is_empty(),
        "lines were shipped from a reset position"
    );
    assert_eq!(
        fs::read_to_string(cursors.join("cursors.json")).unwrap(),
        newer,
        "the newer agent's cursors were changed"
    );
}

#[test]
fn the_socket_check_sees_a_listener() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let found = listening_sockets(std::process::id());
    drop(listener);
    assert!(!found.is_empty(), "a bound listener was not seen");
}

/// The TCP sockets `pid` listens on, from its socket inodes and the kernel's tables.
#[cfg(target_os = "linux")]
fn listening_sockets(pid: u32) -> Vec<String> {
    let inodes: std::collections::HashSet<String> = fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .flatten()
        .filter_map(|e| fs::read_link(e.path()).ok())
        .filter_map(|link| {
            let text = link.to_str()?;
            Some(text.strip_prefix("socket:[")?.strip_suffix(']')?.to_owned())
        })
        .collect();
    let mut found = Vec::new();
    for table in ["tcp", "tcp6"] {
        let path = format!("/proc/net/{table}");
        // A host with IPv6 off has no table for it.
        if table == "tcp6" && !Path::new(&path).exists() {
            continue;
        }
        let text = fs::read_to_string(path).unwrap();
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            // Column 3 is the state, 0A being LISTEN, and column 9 the socket's inode.
            if cols.get(3) == Some(&"0A") && cols.get(9).is_some_and(|i| inodes.contains(*i)) {
                found.push(format!("{table} {}", cols.get(1).unwrap_or(&"")));
            }
        }
    }
    found
}

/// The TCP sockets `pid` listens on, as `lsof` lists them.
#[cfg(target_os = "macos")]
fn listening_sockets(pid: u32) -> Vec<String> {
    let output = Command::new("lsof")
        .args(["-nP", "-a", "-p", &pid.to_string(), "-iTCP", "-sTCP:LISTEN"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .skip(1)
        .map(str::to_owned)
        .collect()
}

/// The TCP sockets `pid` listens on, as `netstat` lists them.
#[cfg(windows)]
fn listening_sockets(pid: u32) -> Vec<String> {
    let output = Command::new("netstat")
        .args(["-ano", "-p", "TCP"])
        .output()
        .unwrap();
    let pid = pid.to_string();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|l| l.contains("LISTENING") && l.split_whitespace().last() == Some(pid.as_str()))
        .map(str::to_owned)
        .collect()
}

/// The service control manager starts the agent, which ships a line, then stops it cleanly.
/// Needs an administrator, as the CI runner is.
#[cfg(windows)]
#[test]
fn the_service_control_manager_starts_and_stops_the_agent() {
    let dir = service_dir().unwrap();
    fs::write(dir.path().join("app.log"), "hello from the service\n").unwrap();
    let config = write_config(dir.path(), &file_source(dir.path()));
    let service = ScService::install("Stop", &config);
    service.sc("start");
    service.wait_for("RUNNING");
    assert!(
        wait_until(WAIT, || shipped(dir.path(), "hello from the service")),
        "the service shipped nothing"
    );

    service.sc("stop");
    let stopped = service.wait_for("STOPPED");
    assert_eq!(
        sc_word(&stopped, "WIN32_EXIT_CODE", 0),
        Some("0"),
        "a clean stop reports a failure: {stopped}"
    );
}

/// A start through a junction an administrator planted over the cursor folder is refused, its
/// reason reaches the Application log, and nothing is written through the junction.
#[cfg(windows)]
#[test]
fn a_service_start_through_a_junction_is_refused_and_says_why() {
    let dir = service_dir().unwrap();
    let config = write_config(dir.path(), &file_source(dir.path()));
    let service = ScService::install("Junction", &config);
    let log = service_log();
    let logged = fs::metadata(&log).map_or(0, |m| usize::try_from(m.len()).unwrap_or(usize::MAX));
    let elsewhere = service_dir().unwrap();
    let state = dir.path().join("state");
    fs::create_dir_all(&state).unwrap();
    let cursors = state.join("cursors").display().to_string();
    let target = elsewhere.path().display().to_string();
    let made = Command::new("cmd")
        .args(["/C", "mklink", "/J", &cursors, &target])
        .output()
        .unwrap();
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );

    service.sc("start");
    service.wait_for("STOPPED");
    let error = last_service_error(service.2);
    assert!(
        error.contains("cursors"),
        "the reason names the folder: {error}"
    );
    let written = fs::read(&log).unwrap_or_default();
    let written = String::from_utf8_lossy(written.get(logged..).unwrap_or_default());
    assert!(
        written.contains("cursors"),
        "agent.log lacks the reason: {written}"
    );
    assert!(
        fs::read_dir(elsewhere.path()).unwrap().next().is_none(),
        "something was written through the junction"
    );
}

/// A killed agent is started again by the service control manager's recovery action and
/// reads on from its stored position.
#[cfg(windows)]
#[test]
fn the_service_control_manager_restarts_the_agent_after_a_crash() {
    let dir = service_dir().unwrap();
    let log = dir.path().join("app.log");
    fs::write(&log, "before the crash\n").unwrap();
    let config = write_config(dir.path(), &file_source(dir.path()));
    let service = ScService::install("Crash", &config);
    sc_exe(&[
        "failure",
        &service.0,
        "reset=",
        "0",
        "actions=",
        "restart/1000",
    ]);
    service.sc("start");
    let first = service.wait_for("RUNNING");
    assert!(wait_until(WAIT, || shipped(dir.path(), "before the crash")));

    let pid = sc_word(&first, "PID", 0).unwrap().to_owned();
    let killed = Command::new("taskkill")
        .args(["/F", "/PID", &pid])
        .status()
        .unwrap();
    assert!(killed.success(), "taskkill: {killed}");
    assert!(
        wait_until(30, || {
            let text = service.sc("queryex");
            sc_word(&text, "STATE", 1) == Some("RUNNING")
                && sc_word(&text, "PID", 0).is_some_and(|p| p != pid)
        }),
        "the agent was not restarted: {}",
        service.sc("queryex")
    );

    let mut file = fs::OpenOptions::new().append(true).open(&log).unwrap();
    std::io::Write::write_all(&mut file, b"after the crash\n").unwrap();
    assert!(
        wait_until(WAIT, || shipped(dir.path(), "after the crash")),
        "the restarted agent did not read on"
    );
}

/// A parameter change, as `sc control <service> paramchange` sends it, makes the service re-read
/// its config: a good change restarts the pipeline from its cursors, and one the agent refuses
/// leaves it running on the last good config, with the reason in its log.
#[cfg(windows)]
#[test]
fn a_parameter_change_reloads_the_config_and_a_refused_one_keeps_the_last() {
    let dir = service_dir().unwrap();
    let log = dir.path().join("app.log");
    fs::write(&log, "before the reload\n").unwrap();
    let config = write_config(dir.path(), &file_source(dir.path()));
    let service = ScService::install("Reload", &config);
    service.sc("start");
    service.wait_for("RUNNING");
    assert!(wait_until(WAIT, || shipped(
        dir.path(),
        "before the reload"
    )));
    let paramchange = || sc_exe(&["control", &service.0, "paramchange"]);
    let append = |text: &str| {
        let mut file = fs::OpenOptions::new().append(true).open(&log).unwrap();
        std::io::Write::write_all(&mut file, text.as_bytes()).unwrap();
    };

    let good = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("{good}pipeline:\n  max_events: 9\n")).unwrap();
    let sent = paramchange();
    assert!(
        !sent.contains("FAILED"),
        "the service refused the control: {sent}"
    );
    assert!(
        wait_until(WAIT, || shipped(dir.path(), "agent config reloaded")),
        "the pipeline did not restart: {}",
        last_service_error(service.2)
    );
    append("after the reload\n");
    assert!(wait_until(WAIT, || shipped(dir.path(), "after the reload")));

    let logged = fs::metadata(service_log()).map_or(0, |m| usize::try_from(m.len()).unwrap_or(0));
    fs::write(&config, format!("{good}no_such_key: 1\n")).unwrap();
    paramchange();
    assert!(
        wait_until(WAIT, || {
            let text = fs::read(service_log()).unwrap_or_default();
            String::from_utf8_lossy(text.get(logged..).unwrap_or_default())
                .contains("config reload refused")
        }),
        "the refusal was not logged"
    );
    assert_eq!(
        sc_word(&service.sc("queryex"), "STATE", 1),
        Some("RUNNING"),
        "a refused config stopped the service"
    );
    append("after the refusal\n");
    assert!(wait_until(WAIT, || shipped(
        dir.path(),
        "after the refusal"
    )));
}

/// With the sink holding a batch unanswered, a stop still ends inside the 20 s the
/// service tells the service control manager to wait, and reports no failure. scalo's disk buffer
/// hears the same stop.
#[cfg(windows)]
#[test]
fn a_stop_with_the_sink_hung_ends_inside_the_stop_wait() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let accepted = std::sync::Arc::clone(&accepted);
        // Holds every connection open and never answers.
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming().flatten() {
                held.push(stream);
                accepted.store(!held.is_empty(), std::sync::atomic::Ordering::SeqCst);
            }
        });
    }

    let dir = service_dir().unwrap();
    fs::write(dir.path().join("app.log"), "held by the sink\n").unwrap();
    let config = dir.path().join("agent.yaml");
    fs::write(
        &config,
        format!(
            "state_dir: '{state}'\nspool: {{ enabled: true }}\nsources:\n{sources}sink:\n  \
             type: http\n  endpoints:\n    - url: http://127.0.0.1:{port}/ingest\n",
            state = dir.path().join("state").display(),
            sources = file_source(dir.path()),
        ),
    )
    .unwrap();
    let service = ScService::install("Hung", &config.display().to_string());
    service.sc("start");
    service.wait_for("RUNNING");
    assert!(
        wait_until(WAIT, || accepted.load(std::sync::atomic::Ordering::SeqCst)),
        "the agent never reached the sink"
    );

    let heard = || {
        let log = fs::read(service_log()).unwrap_or_default();
        let log = String::from_utf8_lossy(&log);
        log.matches("Drain task shutting down").count()
    };
    let before = heard();
    let stopping = Instant::now();
    service.sc("stop");
    let stopped = service.wait_for("STOPPED");
    let took = stopping.elapsed();
    assert!(took < Duration::from_secs(20), "the stop took {took:?}");
    assert!(heard() > before, "the disk buffer never heard the stop");
    assert_eq!(
        sc_word(&stopped, "WIN32_EXIT_CODE", 0),
        Some("0"),
        "{stopped}"
    );
}

/// A folder under `ProgramData`, as the service runs as SYSTEM and refuses a config that the
/// test's own account, owner of its temp folder, could change.
#[cfg(windows)]
fn service_dir() -> std::io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .prefix("HyperIAgentTest")
        .tempdir_in(std::env::var_os("ProgramData").unwrap())
}

/// Leaves `dir` and what is in it owned by Administrators and changeable by them and SYSTEM
/// alone, as the MSI leaves the agent's own folder.
#[cfg(windows)]
fn lock_down(dir: &Path) {
    // An (OI)(CI) grant does nothing on a file, so the files are reset to inherit instead.
    let everything = dir.join("*");
    let steps: [(&Path, &[&str]); 3] = [
        (
            dir,
            &[
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
            ],
        ),
        (&everything, &["/reset", "/T"]),
        (dir, &["/setowner", "*S-1-5-32-544", "/T"]),
    ];
    for (target, args) in steps {
        let output = Command::new("icacls")
            .arg(target)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "icacls {args:?}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}

/// Whether the file sink in `dir` holds `text`.
#[cfg(windows)]
fn shipped(dir: &Path, text: &str) -> bool {
    fs::read_to_string(dir.join("out.ndjson"))
        .unwrap_or_default()
        .contains(text)
}

/// Polls `done` for up to `secs` seconds.
fn wait_until(secs: u64, mut done: impl FnMut() -> bool) -> bool {
    let until = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < until {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    done()
}

/// A test service, its config and when it was created, stopped and deleted when dropped.
#[cfg(windows)]
struct ScService(String, String, Instant);

#[cfg(windows)]
impl ScService {
    /// The built binary as a demand-start service running `config`, named for this test.
    fn install(label: &str, config: &str) -> Self {
        lock_down(Path::new(config).parent().unwrap());
        let name = format!("HyperIAgentTest{label}{}", std::process::id());
        let bin_path = format!(
            "\"{}\" run --service --config \"{config}\"",
            env!("CARGO_BIN_EXE_hyperi-agent")
        );
        let service = Self(name, config.to_owned(), Instant::now());
        let created = sc_exe(&[
            "create", &service.0, "binPath=", &bin_path, "start=", "demand",
        ]);
        assert!(created.contains("SUCCESS"), "sc.exe create: {created}");
        service
    }

    fn sc(&self, verb: &str) -> String {
        sc_exe(&[verb, &self.0])
    }

    /// The `sc.exe queryex` text once the service reaches `state`.
    fn wait_for(&self, state: &str) -> String {
        let mut text = String::new();
        // `STATE : 4  RUNNING`: the second word is the state's name.
        let reached = wait_until(30, || {
            text = self.sc("queryex");
            sc_word(&text, "STATE", 1) == Some(state)
        });
        assert!(
            reached,
            "{} never reached {state}: {text}\nits last error: {}\nvalidate says: {}",
            self.0,
            last_service_error(self.2),
            validate(&self.1)
        );
        text
    }
}

#[cfg(windows)]
impl Drop for ScService {
    fn drop(&mut self) {
        self.sc("stop");
        self.sc("delete");
    }
}

/// What `validate` says of `config`, run as the test's account.
#[cfg(windows)]
fn validate(config: &str) -> String {
    let output = agent(&["validate", "--config", config]);
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// The newest event the agent wrote to the Application log since `since`. Every test service
/// reports under the one source name, so the time keeps another test's event out.
#[cfg(windows)]
fn last_service_error(since: Instant) -> String {
    let query = format!(
        "*[System[Provider[@Name='HyperIAgent'] and TimeCreated[timediff(@SystemTime) <= {}]]]",
        since.elapsed().as_millis() + 1000
    );
    let output = Command::new("wevtutil")
        .args(["qe", "Application", "/c:1", "/rd:true", "/f:xml"])
        .arg(format!("/q:{query}"))
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The log a service writes, in the default state folder whatever its config says.
#[cfg(windows)]
fn service_log() -> std::path::PathBuf {
    Path::new(&std::env::var_os("ProgramData").unwrap()).join(r"HyperI\Agent\state\agent.log")
}

/// What `sc.exe` printed to stdout, where it reports failures too.
#[cfg(windows)]
fn sc_exe(args: &[&str]) -> String {
    let output = Command::new("sc.exe").args(args).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Word `n` after `name :` in `sc.exe query` output.
#[cfg(windows)]
fn sc_word<'a>(text: &'a str, name: &str, n: usize) -> Option<&'a str> {
    text.lines()
        .map(str::trim_start)
        .find(|l| l.starts_with(name))
        .and_then(|l| l.split_once(':'))
        .and_then(|(_, value)| value.split_whitespace().nth(n))
}

/// A config tailing `*.log` in `dir` into `out.ndjson`, with no heartbeat, and `extra` after it.
#[cfg(unix)]
fn reload_config_text(dir: &Path, extra: &str) -> String {
    format!(
        "state_dir: '{state}'\npipeline:\n  heartbeat_secs: 0\n  max_wait_ms: 50\n{extra}sources:\n{sources}sink:\n  type: file\n  path: '{out}'\n",
        state = dir.join("state").display(),
        sources = file_source(dir),
        out = dir.join("out.ndjson").display(),
    )
}

/// The `message` of each record in `out.ndjson`, in order.
#[cfg(unix)]
fn messages(dir: &Path) -> Vec<String> {
    fs::read_to_string(dir.join("out.ndjson"))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|record| record["event"]["message"].as_str().map(str::to_owned))
        .collect()
}

#[cfg(unix)]
fn append_lines(dir: &Path, prefix: &str, count: usize) {
    use std::io::Write as _;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("app.log"))
        .unwrap();
    for i in 0..count {
        writeln!(file, "{prefix}-{i:03}").unwrap();
    }
}

#[cfg(unix)]
fn shipped_lines(dir: &Path, prefix: &str, count: usize) -> bool {
    let have = messages(dir);
    (0..count).all(|i| have.contains(&format!("{prefix}-{i:03}")))
}

/// How many times the pipeline has been restarted by a reload.
#[cfg(unix)]
fn reloads(dir: &Path) -> usize {
    messages(dir)
        .iter()
        .filter(|m| *m == "agent config reloaded")
        .count()
}

/// A running agent that logs to a file, and is killed when dropped.
#[cfg(unix)]
struct Agent {
    child: std::process::Child,
    log: std::path::PathBuf,
}

#[cfg(unix)]
impl Agent {
    /// Starts `run` on `config` in `dir`, telling systemd's socket `dir/notify` where there is one.
    fn start(dir: &Path, config: &str) -> Self {
        let log = dir.join("agent.err");
        let mut command = program();
        command
            .args(["run", "--config", &dir.join(config).display().to_string()])
            .env("LOG_FORMAT", "json")
            .stdout(Stdio::null())
            .stderr(fs::File::create(&log).unwrap());
        if dir.join("notify").exists() {
            command
                .env("NOTIFY_SOCKET", dir.join("notify"))
                .env("WATCHDOG_USEC", "3600000000");
        }
        Self {
            child: command.spawn().unwrap(),
            log,
        }
    }

    /// Sends SIGHUP.
    fn hup(&self) {
        let sent = Command::new("kill")
            .args(["-HUP", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());
    }

    fn logged(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn alive(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }
}

#[cfg(unix)]
impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
fn write_reload_config(dir: &Path, extra: &str) {
    fs::write(dir.join("agent.yaml"), reload_config_text(dir, extra)).unwrap();
}

/// A SIGHUP with a changed config stops the pipeline and starts one from the stored cursors:
/// every line is delivered once, and systemd is told in order.
#[cfg(unix)]
#[test]
fn sighup_restarts_the_pipeline_from_its_cursors_and_loses_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    write_reload_config(dir, "");
    append_lines(dir, "a", 20);
    #[cfg(target_os = "linux")]
    let notify = {
        let socket = std::os::unix::net::UnixDatagram::bind(dir.join("notify")).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        socket
    };
    let agent = Agent::start(dir, "agent.yaml");
    assert!(
        wait_until(WAIT, || shipped_lines(dir, "a", 20)),
        "{}",
        agent.logged()
    );

    write_reload_config(dir, "  max_events: 9\n");
    agent.hup();
    assert!(wait_until(WAIT, || reloads(dir) == 1), "{}", agent.logged());
    append_lines(dir, "b", 20);
    assert!(
        wait_until(WAIT, || shipped_lines(dir, "b", 20)),
        "{}",
        agent.logged()
    );
    assert!(
        agent
            .logged()
            .contains("restarting from the stored cursors")
    );

    let all = messages(dir);
    for prefix in ["a", "b"] {
        for i in 0..20 {
            let line = format!("{prefix}-{i:03}");
            assert_eq!(all.iter().filter(|m| **m == line).count(), 1, "{line}");
        }
    }
    drop(agent);

    #[cfg(target_os = "linux")]
    {
        let mut told = Vec::new();
        let mut buf = [0_u8; 64];
        while let Ok(n) = notify.recv(&mut buf) {
            told.push(String::from_utf8_lossy(&buf[..n]).into_owned());
        }
        assert_eq!(told, ["READY=1", "WATCHDOG=1", "RELOADING=1", "READY=1"]);
    }
}

/// A config the agent refuses leaves it running on the one it has, with the reason logged, and
/// a later good one takes over.
#[cfg(unix)]
#[test]
fn sighup_with_a_refused_config_keeps_running_and_says_why() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    write_reload_config(dir, "");
    append_lines(dir, "a", 5);
    let mut agent = Agent::start(dir, "agent.yaml");
    assert!(
        wait_until(WAIT, || shipped_lines(dir, "a", 5)),
        "{}",
        agent.logged()
    );

    write_reload_config(dir, "  no_such_key: 1\n");
    agent.hup();
    assert!(
        wait_until(WAIT, || agent.logged().contains("config reload refused")),
        "{}",
        agent.logged()
    );
    assert!(agent.logged().contains("no_such_key"), "{}", agent.logged());
    append_lines(dir, "b", 5);
    assert!(
        wait_until(WAIT, || shipped_lines(dir, "b", 5)),
        "{}",
        agent.logged()
    );
    assert!(agent.alive());
    assert_eq!(reloads(dir), 0, "a refused config restarted the pipeline");

    write_reload_config(dir, "  max_events: 9\n");
    agent.hup();
    assert!(wait_until(WAIT, || reloads(dir) == 1), "{}", agent.logged());

    let moved = reload_config_text(dir, "").replace("/state'", "/state2'");
    fs::write(dir.join("agent.yaml"), moved).unwrap();
    agent.hup();
    let said = || agent.logged().contains("state_dir changed");
    assert!(wait_until(WAIT, said), "{}", agent.logged());
}

/// A reload that changes only `log.level` restarts nothing, and the level holds: at `error` the
/// restart a later reload makes is not logged at info.
#[cfg(unix)]
#[test]
fn sighup_with_only_a_log_level_change_does_not_restart_and_applies_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    write_reload_config(dir, "");
    append_lines(dir, "a", 5);
    let mut agent = Agent::start(dir, "agent.yaml");
    assert!(
        wait_until(WAIT, || shipped_lines(dir, "a", 5)),
        "{}",
        agent.logged()
    );

    fs::write(
        dir.join("agent.yaml"),
        format!("log:\n  level: error\n{}", reload_config_text(dir, "")),
    )
    .unwrap();
    agent.hup();
    assert!(
        wait_until(WAIT, || agent
            .logged()
            .contains("only the log level changed")),
        "{}",
        agent.logged()
    );
    append_lines(dir, "b", 5);
    assert!(
        wait_until(WAIT, || shipped_lines(dir, "b", 5)),
        "{}",
        agent.logged()
    );
    assert_eq!(reloads(dir), 0, "a log level change restarted the pipeline");

    // The same config again restarts the pipeline, which logs its restart at info.
    agent.hup();
    assert!(wait_until(WAIT, || reloads(dir) == 1), "{}", agent.logged());
    assert!(
        !agent
            .logged()
            .contains("restarting from the stored cursors"),
        "info was logged at the error level: {}",
        agent.logged()
    );
    assert!(agent.alive());
}

/// `kill -TERM`, as systemd and launchd stop the agent.
#[cfg(unix)]
fn terminate(agent: &Agent) {
    let sent = Command::new("kill")
        .args(["-TERM", &agent.child.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
}

/// A SIGTERM ships the lines the agent has in hand, though their batch is not full or due, and
/// the agent ends with no failure.
#[cfg(unix)]
#[test]
fn sigterm_ships_the_lines_in_hand_and_ends_with_no_failure() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let text = reload_config_text(dir, "  max_events: 10\n");
    fs::write(
        dir.join("agent.yaml"),
        text.replace("max_wait_ms: 50", "max_wait_ms: 3600000"),
    )
    .unwrap();
    // Two batches fill, a warning of the agent's own among them, which shows the agent has read
    // the file. The rest wait an hour.
    append_lines(dir, "a", 25);
    let mut agent = Agent::start(dir, "agent.yaml");
    assert!(
        wait_until(WAIT, || shipped_lines(dir, "a", 10)),
        "shipped {:?}: {}",
        messages(dir),
        agent.logged()
    );
    assert!(!shipped_lines(dir, "a", 25), "the last batch was not held");

    terminate(&agent);
    let mut status = None;
    assert!(
        wait_until(WAIT, || {
            status = agent.child.try_wait().unwrap();
            status.is_some()
        }),
        "still running: {}",
        agent.logged()
    );
    assert_eq!(status.unwrap().code(), Some(0), "{}", agent.logged());
    assert!(shipped_lines(dir, "a", 25), "{}", agent.logged());
}

/// With no `sources`, the agent starts on what this host has.
#[cfg(unix)]
#[test]
fn a_config_with_only_a_sink_runs_the_default_sources() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    fs::write(
        dir.join("agent.yaml"),
        format!(
            "state_dir: '{}'\npipeline: {{ heartbeat_secs: 1, max_wait_ms: 50 }}\nsink: {{ type: file, path: '{}' }}\n",
            dir.join("state").display(),
            dir.join("out.ndjson").display()
        ),
    )
    .unwrap();
    let config = dir.join("agent.yaml").display().to_string();
    let output = agent(&["validate", "--config", &config, "--explain"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("nothing was detected") {
        assert!(
            std::env::var_os("CI").is_none(),
            "a CI host has logs to read: {stderr}"
        );
        eprintln!("skipping: this host has no default source");
        return;
    }
    assert!(output.status.success(), "{stderr}");

    let mut agent = Agent::start(dir, "agent.yaml");
    let from = |name: &str| {
        fs::read_to_string(dir.join("out.ndjson"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|record| record["source"]["type"] == "agent" && record["source"]["name"] == name)
    };
    assert!(
        wait_until(WAIT, || from("start").is_some()
            && from("heartbeat").is_some()),
        "{}",
        agent.logged()
    );
    assert_eq!(from("checks"), None, "the checks are off by default");
    let beat = from("heartbeat").unwrap();
    assert_eq!(
        beat["event"]["collection"]["level"], "medium",
        "the default selection reports its level: {beat}"
    );
    assert!(agent.alive(), "{}", agent.logged());
}

/// Without root the config is the test's own account's, so the checks say so and judge nothing.
#[cfg(unix)]
#[test]
fn the_checks_refuse_a_config_an_administrator_does_not_control() {
    use std::os::unix::fs::MetadataExt;

    let dir = tempfile::tempdir().unwrap();
    let sources = file_source(dir.path()) + "profiles: [tls-check]\n";
    let config = write_config(dir.path(), &sources);
    let agent = start_agent(dir.path(), &config);
    let out = dir.path().join("out.ndjson");
    let summary = || {
        fs::read_to_string(&out)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|record| record["event"]["compliance"]["control"] == "tls.summary")
    };
    let logged = || fs::read_to_string(dir.path().join("agent.stderr")).unwrap();
    assert!(wait_until(WAIT, || summary().is_some()), "{}", logged());
    let event = summary().unwrap()["event"].take();
    if fs::metadata(&config).unwrap().uid() == 0 {
        let code = event["compliance"]["status_code"].as_str().unwrap();
        assert!(!["error", "profile_error"].contains(&code), "{event}");
        return;
    }
    assert_eq!(event["compliance"]["status_code"], "untrusted", "{event}");
    assert_eq!(event["report"]["checks"], 0, "{event}");
    let message = event["message"].as_str().unwrap();
    assert!(message.contains("agent.yaml"), "{message}");
    drop(agent);
}

/// `hyperi-agent tap` shows a running agent's records as they are sent, and with the tap off
/// there is nothing to attach to.
#[cfg(unix)]
#[test]
fn the_tap_shows_a_scrubbed_record_and_opens_no_socket_when_off() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    // Split so secret scanners of this repo pass it over.
    let token = concat!("ghp_", "R2b9Kq7LmX4vT8zW1nY6pC3sD5fG0hJ2kQ9w");
    let config = dir.join("agent.yaml").display().to_string();
    write_reload_config(dir, "");
    append_lines(dir, "a", 1);
    let agent_on = Agent::start(dir, "agent.yaml");
    assert!(
        wait_until(WAIT, || shipped_lines(dir, "a", 1)),
        "{}",
        agent_on.logged()
    );
    let seen = dir.join("tap.out");
    let mut tap = program()
        .args(["tap", "--source", "logs", "--config", &config])
        .stdout(fs::File::create(&seen).unwrap())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // Nothing says when the viewer is attached, so a line is written until it shows one.
    let mut n = 0;
    let shown = wait_until(WAIT, || {
        n += 1;
        append_lines(dir, &format!("pushed-{n} with {token}"), 1);
        fs::read_to_string(&seen).is_ok_and(|text| text.contains("pushed-"))
    });
    tap.kill().unwrap();
    tap.wait().unwrap();
    let text = fs::read_to_string(&seen).unwrap();
    assert!(shown, "{text}{}", agent_on.logged());
    assert!(
        text.contains("[GITHUB_PAT_REDACTED]") && !text.contains(token),
        "{text}"
    );
    drop(agent_on);

    let off = tempfile::tempdir().unwrap();
    let off = off.path();
    let text = reload_config_text(off, "");
    fs::write(
        off.join("agent.yaml"),
        format!("tap: {{ enabled: false }}\n{text}"),
    )
    .unwrap();
    append_lines(off, "a", 1);
    let agent_off = Agent::start(off, "agent.yaml");
    assert!(
        wait_until(WAIT, || shipped_lines(off, "a", 1)),
        "{}",
        agent_off.logged()
    );
    assert!(!agent_core::tap::unix::socket_path(&off.join("state")).exists());
    let config = off.join("agent.yaml").display().to_string();
    let output = agent(&["tap", "--config", &config]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && stderr.contains("tap.enabled is false"),
        "{stderr}"
    );
}

/// Answers each request on a port of its own with `page`, and gives what was asked. With no page
/// it takes each connection and never answers.
#[cfg(not(target_os = "macos"))]
fn serve(page: Option<&'static str>) -> (std::net::SocketAddr, Asked) {
    use std::io::{BufRead, BufReader, Read};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let asked = Asked::default();
    let seen = asked.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().map_while(Result::ok) {
            let Some(page) = page else {
                // Open for as long as the test runs.
                std::mem::forget(stream);
                continue;
            };
            let seen = seen.clone();
            std::thread::spawn(move || {
                let mut from = BufReader::new(&stream);
                loop {
                    let (mut head, mut length) = (String::new(), 0);
                    while !head.ends_with("\r\n\r\n") {
                        let start = head.len();
                        if from.read_line(&mut head).unwrap_or(0) == 0 {
                            return;
                        }
                        let line = head[start..].to_ascii_lowercase();
                        if let Some(n) = line.strip_prefix("content-length:") {
                            length = n.trim().parse().unwrap();
                        }
                    }
                    let mut body = vec![0; length];
                    if from.read_exact(&mut body).is_err() {
                        return;
                    }
                    let text = head + &String::from_utf8_lossy(&body);
                    seen.0.lock().unwrap().push(text);
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n\r\n{page}",
                        page.len()
                    );
                    if (&stream).write_all(answer.as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    (at, asked)
}

/// Every request a [`serve`] took, its head and body.
#[cfg(not(target_os = "macos"))]
#[derive(Clone, Default)]
struct Asked(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

#[cfg(not(target_os = "macos"))]
impl Asked {
    fn has(&self, text: &str) -> bool {
        self.0.lock().unwrap().iter().any(|one| one.contains(text))
    }
}

/// The agent runs its own binary to read a service, and one that never answers costs itself alone.
#[cfg(not(target_os = "macos"))]
#[test]
fn a_services_metrics_reach_the_collector_beside_one_that_never_answers() {
    const PAGE: &str = "# HELP app_requests_total Requests.\n# TYPE app_requests_total counter\napp_requests_total{code=\"200\"} 7\napp_info{service_name=\"sshd\"} 1\napp_dsn{url=\"postgres://app:hunter2hunter2@db/x\"} 1\n";
    let (app, app_asked) = serve(Some(PAGE));
    let (slow, _) = serve(None);
    let (collector, sent) = serve(Some(""));
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let config = dir.join("agent.yaml");
    let text = format!(
        "state_dir: '{state}'\nsources:\n{sources}sink: {{ type: file, path: '{out}' }}\nmetrics:\n  interval_secs: 10\n  otlp: {{ endpoint: 'http://{collector}', protocol: http, gzip: false }}\n  host: {{ enabled: false }}\n  services:\n    enabled: true\n    scrape:\n      - {{ name: app, url: 'http://{app}/metrics?all=1' }}\n      - {{ name: slow, url: 'http://{slow}/metrics' }}\n",
        state = dir.join("state").display(),
        sources = file_source(dir),
        out = dir.join("out.ndjson").display(),
    );
    fs::write(&config, text).unwrap();
    let config = config.display().to_string();

    let output = agent(&["validate", "--config", &config, "--explain"]);
    let said = String::from_utf8_lossy(&output.stdout);
    let line = format!("metrics: app from http://{app}/...");
    assert!(said.contains(&line), "{said}");

    let mut agent = start_agent(dir, &config);
    let logged = || fs::read_to_string(dir.join("agent.stderr")).unwrap_or_default();
    let done = wait_until(WAIT, || {
        sent.has("app_requests_total") && logged().contains("slow")
    });
    agent.kill().unwrap();
    agent.wait().unwrap();
    assert!(done, "{}", logged());
    assert!(app_asked.has("GET /metrics?all=1 HTTP/1.1\r\n"));
    assert!(sent.has("POST /v1/metrics"));
    // Under the service's own name, as protobuf writes the attribute.
    let requests = sent.0.lock().unwrap().clone();
    let of_app = requests
        .iter()
        .find(|one| one.contains("app_requests_total"));
    assert!(of_app.is_some_and(|one| one.contains("service.name\u{12}\u{5}\n\u{3}app")));
    // What a service may not say of itself, and what holds a credential.
    // The first with its length before it, as the host's own name may have it.
    for never in ["\u{4}sshd", "app_info", "hunter2", "app_dsn"] {
        assert!(!sent.has(never), "{never}");
    }
    assert!(!logged().contains("hunter2"));
    // The page's own limit ends the wait, never the helper's.
    assert!(!logged().contains("no answer in time"), "{}", logged());
}

/// A service found by its definition is read from the page its own config names.
#[cfg(target_os = "linux")]
#[test]
fn a_service_found_on_the_host_sends_its_metrics() {
    const PAGE: &str = "Active connections: 3 \nserver accepts handled requests\n 8 7 9 \nReading: 0 Writing: 1 Waiting: 2 \n";
    let (page, _) = serve(Some(PAGE));
    let (collector, sent) = serve(Some(""));
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let nginx = dir.join("nginx.conf");
    let served =
        format!("http {{ server {{ listen {page}; location = /s {{ stub_status; }} }} }}\n");
    fs::write(&nginx, served).unwrap();
    let definition = dir.join("shop.yaml");
    let text = format!(
        "id: shop\nname: shop\nos: linux\nformat: nginx\nmetrics: stub_status\ninstalled: [{{ file: '{0}' }}]\nconfig: [{{ file: '{0}' }}]\nlogs: [{{ part: access, file: /a.log }}]\n",
        nginx.display()
    );
    fs::write(&definition, text).unwrap();
    let config = dir.join("agent.yaml");
    let text = format!(
        "state_dir: '{}'\nsources:\n{}sink: {{ type: file, path: '{}' }}\ndiscover: {{ definitions: ['{}'] }}\nmetrics:\n  interval_secs: 10\n  otlp: {{ endpoint: 'http://{collector}', protocol: http, gzip: false }}\n  host: {{ enabled: false }}\n  services: {{ enabled: true }}\n",
        dir.join("state").display(),
        file_source(dir),
        dir.join("out.ndjson").display(),
        definition.display(),
    );
    fs::write(&config, text).unwrap();
    let config = config.display().to_string();

    let output = agent(&["validate", "--config", &config, "--explain"]);
    let said = String::from_utf8_lossy(&output.stdout);
    let line = format!("metrics: nginx from http://{page}/...");
    assert!(said.contains(&line), "{said}");

    let mut agent = start_agent(dir, &config);
    let logged = || fs::read_to_string(dir.join("agent.stderr")).unwrap_or_default();
    let done = wait_until(WAIT, || sent.has("nginx.connections_handled"));
    agent.kill().unwrap();
    agent.wait().unwrap();
    assert!(done, "{}", logged());
}

/// A definition that can't be used costs its own service's metrics, never the log pipeline.
#[cfg(not(target_os = "macos"))]
#[test]
fn a_bad_definition_with_metrics_costs_that_service_alone() {
    const OS: &str = std::env::consts::OS;
    let (built_in, metrics) = if cfg!(windows) {
        ("iis", "iis")
    } else {
        ("nginx", "stub_status")
    };
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let at = dir.join("app").display().to_string();
    let bad = format!("metrics: {metrics}\nhandler: nope\n");
    let logs = format!("logs: [{{ part: access, file: '{at}' }}]\n");
    let mut definitions = Vec::new();
    let good = format!("metrics: {metrics}\n{logs}");
    for (id, rest) in [
        ("odd", &bad),
        ("left-out", &bad),
        (built_in, &logs),
        ("away", &good),
    ] {
        let path = dir.join(format!("{id}.yaml"));
        let text = format!(
            "id: {id}\nname: {id}\nos: {OS}\n{rest}installed: [{{ file: '{at}' }}]\nconfig: [{{ file: '{at}' }}]\n"
        );
        fs::write(&path, text).unwrap();
        definitions.push(format!("'{}'", path.display()));
    }
    let definitions = definitions.join(", ");
    let config = dir.join("agent.yaml");
    let text = format!(
        "state_dir: '{}'\nsources:\n{}sink: {{ type: file, path: '{}' }}\nleave_out: [left-out]\ndiscover: {{ definitions: [{definitions}] }}\nmetrics:\n  otlp: {{ endpoint: 'http://127.0.0.1:9', protocol: http }}\n  services: {{ enabled: true }}\n",
        dir.join("state").display(),
        file_source(dir),
        dir.join("out.ndjson").display(),
    );
    fs::write(&config, text).unwrap();
    let config = config.display().to_string();

    let output = agent(&["validate", "--config", &config, "--explain"]);
    let said = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{said}{errors}");
    for id in ["odd", built_in] {
        let line = format!("no metrics: {id}: ");
        assert!(said.contains(&line), "{line} in {said}");
    }
    assert!(!said.contains("left-out"), "{said}");
    let away = format!("no metrics: away: none of {at} is present");
    assert!(said.contains(&away), "{away} in {said}");

    let mut agent = start_agent(dir, &config);
    let logged = || fs::read_to_string(dir.join("agent.stderr")).unwrap_or_default();
    let named = ["odd: ".to_owned(), format!("{built_in}: ")];
    let is_named = wait_until(WAIT, || named.iter().all(|id| logged().contains(id)));
    // The log pipeline runs all the same.
    fs::write(dir.join("one.log"), "still here\n").unwrap();
    let out = dir.join("out.ndjson");
    let is_sent = wait_until(WAIT, || {
        fs::read_to_string(&out).is_ok_and(|sent| sent.contains("still here"))
    });
    agent.kill().unwrap();
    agent.wait().unwrap();
    assert!(is_named && is_sent, "{}", logged());
}

#[cfg(target_os = "macos")]
#[test]
fn service_metrics_are_refused_on_a_mac() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), &file_source(dir.path()));
    let mut file = fs::OpenOptions::new().append(true).open(&config).unwrap();
    file.write_all(b"metrics: { services: { enabled: true } }\n")
        .unwrap();
    let output = agent(&["validate", "--config", &config]);
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && said.contains("metrics.services.enabled"),
        "{said}"
    );
}
