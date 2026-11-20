// Project:   hyperi-agent
// File:      crates/agent-core/src/config.rs
// Purpose:   The agent's config file: schema, parsing and validation
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The agent's config file: schema, parsing and validation.
//!
//! One file, named on the command line. Nothing is read from the working directory. A key
//! the schema does not know is an error, because a misspelt key in a security agent's config
//! is a source or a destination silently left out.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use regex::Regex;
use schemars::JsonSchema;
use serde::Deserialize;

use crate::file_sink::{NdjsonFile, Rotation};
use crate::file_tail::{Encoding, FileTailConfig, Identity, Links, Start};
use crate::http_sink::{Auth, Body, Endpoint, HttpSinkConfig, ProxySetting, TlsSettings};
use crate::pipeline::PipelineConfig;
use crate::record::{AgentInfo, Host, Labels};
use crate::secret::read_secret_file;
use crate::syslog_sink::SyslogSinkConfig;

/// The whole config file.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// How the agent names itself in records.
    #[serde(default)]
    pub agent: AgentSection,
    /// Cursors and the reject file live here. Defaults to the platform's state directory.
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
    /// Batching and retry tuning.
    #[serde(default)]
    pub pipeline: PipelineSection,
    /// What to read. Left out, the platform detects what this host has.
    #[serde(default)]
    pub sources: Option<Vec<SourceSection>>,
    /// Catalogue services to find and read, beside `sources`. Off unless named.
    #[serde(default)]
    pub discover: DiscoverSection,
    /// Where to send it.
    pub sink: SinkSection,
}

/// How the agent names itself in records.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentSection {
    /// Stamped on every record. Defaults to the host's machine id, else its name.
    pub id: Option<String>,
    /// Stamped on every record as `tags`, such as a site or a role.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Stamped on every record under `fields`.
    #[serde(default)]
    pub fields: BTreeMap<String, serde_json::Value>,
}

/// Batching and retry tuning.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct PipelineSection {
    /// Records per batch, at most.
    pub max_events: usize,
    /// Bytes per batch, at most (estimated).
    pub max_bytes: usize,
    /// Milliseconds a batch waits to fill.
    pub max_wait_ms: u64,
    /// Milliseconds one delivery attempt may take.
    pub attempt_timeout_ms: u64,
    /// Longest wait between attempts, in seconds.
    pub backoff_max_secs: u64,
    /// Seconds between heartbeat records. 0 turns them off.
    pub heartbeat_secs: u64,
}

impl Default for PipelineSection {
    fn default() -> Self {
        let d = PipelineConfig::default();
        Self {
            max_events: d.max_events,
            max_bytes: d.max_bytes,
            max_wait_ms: duration_ms(d.max_wait),
            attempt_timeout_ms: duration_ms(d.attempt_timeout),
            backoff_max_secs: d.backoff_max.as_secs(),
            heartbeat_secs: 300,
        }
    }
}

/// One source.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SourceSection {
    /// Tail files.
    File(FileSection),
    /// Windows Event Log channels.
    WindowsEventLog(WindowsEventLogSection),
}

impl SourceSection {
    /// The configured name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::File(s) => &s.name,
            Self::WindowsEventLog(s) => &s.name,
        }
    }

    /// Renames the source.
    pub fn set_name(&mut self, name: String) {
        match self {
            Self::File(s) => s.name = name,
            Self::WindowsEventLog(s) => s.name = name,
        }
    }

    /// The `type` value, as written in the file.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::File(_) => "file",
            Self::WindowsEventLog(_) => "windows_event_log",
        }
    }
}

/// Catalogue services to find and read.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct DiscoverSection {
    /// `none`, `all`, or a list of catalogue ids.
    pub services: ServiceSelection,
    /// With `all`: the ids to leave out.
    pub exclude: Vec<String>,
    /// Seconds between looks for services installed since the last.
    pub rescan_secs: u64,
    /// Per service: a config file or log paths that replace what discovery reads.
    pub overrides: BTreeMap<String, ServiceOverride>,
}

impl Default for DiscoverSection {
    fn default() -> Self {
        Self {
            services: ServiceSelection::default(),
            exclude: Vec::new(),
            rescan_secs: 300,
            overrides: BTreeMap::new(),
        }
    }
}

impl DiscoverSection {
    /// Whether discovery looks for `id`.
    #[must_use]
    pub fn selects(&self, id: &str) -> bool {
        match &self.services {
            ServiceSelection::Keyword(SelectionKeyword::None) => false,
            ServiceSelection::Keyword(SelectionKeyword::All) => {
                !self.exclude.iter().any(|e| e == id)
            }
            ServiceSelection::List(ids) => ids.iter().any(|i| i == id),
        }
    }

    /// Whether `services` names `id` itself, as opposed to `all`.
    #[must_use]
    pub fn lists(&self, id: &str) -> bool {
        matches!(&self.services, ServiceSelection::List(ids) if ids.iter().any(|i| i == id))
    }

    /// Whether any service is selected.
    #[must_use]
    pub const fn is_on(&self) -> bool {
        !matches!(
            self.services,
            ServiceSelection::Keyword(SelectionKeyword::None)
        )
    }
}

/// Which catalogue services discovery looks for.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(
    untagged,
    expecting = "`discover.services`: `none`, `all` or a list of service ids"
)]
pub enum ServiceSelection {
    /// `none` or `all`.
    Keyword(SelectionKeyword),
    /// These ids, where found.
    List(Vec<String>),
}

impl Default for ServiceSelection {
    fn default() -> Self {
        Self::Keyword(SelectionKeyword::None)
    }
}

/// `none` or `all`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SelectionKeyword {
    /// No services.
    None,
    /// Every catalogue service on this host.
    All,
}

/// Fixed places for one service, used instead of what discovery reads.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ServiceOverride {
    /// The service's config file, in place of the one its registration names.
    pub config: Option<PathBuf>,
    /// Log globs, in place of the ones its config names.
    pub paths: Vec<String>,
}

/// Where a stream with no stored cursor starts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StartSection {
    /// At its current end.
    #[default]
    Now,
    /// At its first event.
    Oldest,
}

/// A file source.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileSection {
    /// Unique among sources.
    pub name: String,
    /// Glob patterns.
    pub paths: Vec<String>,
    /// Keep only lines matching one of these, when any are given.
    #[serde(default)]
    pub include: Vec<String>,
    /// Drop lines matching any of these.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Where a file found at the first listing, with no stored position, starts. A file
    /// that appears later is read from its first byte.
    #[serde(default)]
    pub start: StartSection,
    /// Milliseconds between reads of the files already found.
    #[serde(default = "default_poll_ms")]
    pub poll_ms: u64,
    /// Milliseconds between listings of `paths` for new files.
    #[serde(default = "default_scan_ms")]
    pub scan_ms: u64,
    /// Longer lines are cut to this many bytes.
    #[serde(default = "default_max_line_bytes")]
    pub max_line_bytes: usize,
    /// Read through symbolic links. Off, so a user who can write a log directory cannot
    /// point the agent at a file only the service account can read.
    #[serde(default)]
    pub follow_symlinks: bool,
    /// A file with no stored position, unmodified for this many seconds, is not read.
    #[serde(default)]
    pub ignore_older_secs: Option<u64>,
    /// The stored position of a file missing for this many seconds is dropped.
    #[serde(default = "default_clean_removed_secs")]
    pub clean_removed_secs: u64,
    /// How file contents are decoded.
    #[serde(default)]
    pub encoding: EncodingSection,
    /// How a file is told apart from others across renames.
    #[serde(default)]
    pub identity: IdentitySection,
}

/// File text encodings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum EncodingSection {
    /// From the byte order mark, else UTF-8.
    #[default]
    Auto,
    /// UTF-8.
    #[serde(rename = "utf-8")]
    Utf8,
    /// UTF-16, little-endian.
    #[serde(rename = "utf-16le")]
    Utf16Le,
    /// UTF-16, big-endian.
    #[serde(rename = "utf-16be")]
    Utf16Be,
}

/// File identity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IdentitySection {
    /// `fingerprint` on Windows and network file systems, `native` elsewhere.
    #[default]
    Auto,
    /// Device and inode, or volume and file index.
    Native,
    /// A hash of the first 1024 bytes.
    Fingerprint,
}

/// A Windows Event Log source. Parsed on every OS so a config is checked the same way
/// everywhere, built only on Windows.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WindowsEventLogSection {
    /// Unique among sources.
    pub name: String,
    /// One channel, with `query` as its `XPath` filter.
    pub channel: Option<String>,
    /// `XPath` filter for `channel`.
    pub query: Option<String>,
    /// A WEF-format `QueryList` file, in place of `channel`.
    pub query_list: Option<PathBuf>,
    /// Channels a host may lack without it being an error.
    #[serde(default)]
    pub optional_channels: Vec<String>,
    /// Where a new channel starts.
    #[serde(default)]
    pub start: StartSection,
}

/// The sink.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SinkSection {
    /// HTTPS intake.
    Http(HttpSection),
    /// Syslog over TLS or TCP.
    Syslog(SyslogSection),
    /// NDJSON file.
    File(FileSinkSection),
}

/// A syslog receiver: RFC 5424 messages, octet-counted (RFC 6587). Syslog has no
/// acknowledgement, so a receiver that fails after a write loses that batch.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SyslogSection {
    /// `host:port`.
    pub address: String,
    /// `tls` or `tcp`.
    #[serde(default)]
    pub transport: SyslogTransport,
    /// Trust and identity, for `tls`.
    #[serde(default)]
    pub tls: TlsSection,
    /// Syslog facility, 0 to 23. Defaults to 16, local0.
    #[serde(default = "default_facility")]
    pub facility: u8,
    /// A longer message is rejected rather than cut.
    #[serde(default = "default_max_message_bytes")]
    pub max_message_bytes: usize,
}

/// How syslog travels.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SyslogTransport {
    /// TLS, the same trust rules as the HTTPS sink.
    #[default]
    Tls,
    /// Plain TCP.
    Tcp,
}

impl SyslogSection {
    /// The sink settings.
    #[must_use]
    pub fn to_sink_config(&self) -> SyslogSinkConfig {
        SyslogSinkConfig {
            address: self.address.clone(),
            tls: (self.transport == SyslogTransport::Tls).then(|| self.tls.to_settings()),
            facility: self.facility,
            app_name: "hyperi-agent".into(),
            max_message_bytes: self.max_message_bytes,
        }
    }
}

impl TlsSection {
    /// The settings a sink takes.
    #[must_use]
    pub fn to_settings(&self) -> TlsSettings {
        TlsSettings {
            extra_ca: self.extra_ca.clone(),
            exclusive: self.exclusive,
            client_identity: self.client_identity.clone(),
        }
    }

    const fn is_default(&self) -> bool {
        self.extra_ca.is_empty() && !self.exclusive && self.client_identity.is_none()
    }
}

/// An HTTPS intake.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpSection {
    /// Tried in order.
    pub endpoints: Vec<EndpointSection>,
    /// Body layout.
    #[serde(default)]
    pub body: BodySection,
    /// Compress request bodies.
    #[serde(default = "default_true")]
    pub gzip: bool,
    /// Statuses that mean stored.
    #[serde(default = "default_delivered_status")]
    pub delivered_status: Vec<u16>,
    /// Sent on every request.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Trust and identity.
    #[serde(default)]
    pub tls: TlsSection,
    /// `none`, `system`, or a proxy URL.
    #[serde(default = "default_proxy")]
    pub proxy: String,
}

/// One intake address.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EndpointSection {
    /// Full URL.
    pub url: String,
    /// Credentials.
    #[serde(default)]
    pub auth: AuthSection,
}

/// Credentials.
#[derive(Clone, Default, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthSection {
    /// None.
    #[default]
    None,
    /// HTTP basic.
    Basic {
        /// User name.
        user: String,
        /// Password. Give this or `password_file`.
        #[serde(default)]
        password: Option<String>,
        /// A file holding the password, read at load under the trust check.
        #[serde(default)]
        password_file: Option<PathBuf>,
    },
    /// Bearer token.
    Bearer {
        /// The token. Give this or `token_file`.
        #[serde(default)]
        token: Option<String>,
        /// A file holding the token, read at load under the trust check.
        #[serde(default)]
        token_file: Option<PathBuf>,
    },
}

impl AuthSection {
    /// Reads a credential named by file into the field beside it.
    fn resolve(&mut self) -> Result<(), String> {
        let (value, file, names) = match self {
            Self::None => return Ok(()),
            Self::Basic {
                password,
                password_file,
                ..
            } => (password, password_file, "`password` and `password_file`"),
            Self::Bearer { token, token_file } => (token, token_file, "`token` and `token_file`"),
        };
        match (value.is_some(), file.take()) {
            (true, None) => Ok(()),
            (false, Some(path)) => {
                let secret = read_secret_file(&path).map_err(|e| e.to_string())?;
                *value = Some(secret);
                Ok(())
            }
            _ => Err(format!("give exactly one of {names}")),
        }
    }
}

impl std::fmt::Debug for AuthSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::None => "None",
            Self::Basic { .. } => "Basic(<redacted>)",
            Self::Bearer { .. } => "Bearer(<redacted>)",
        })
    }
}

/// Body layout.
#[derive(Debug, Clone, Copy, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BodySection {
    /// `{"events":[...]}`
    #[default]
    Events,
    /// `[...]`
    Array,
    /// One record per line.
    Ndjson,
}

/// Trust and identity.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TlsSection {
    /// PEM roots added to the OS's.
    #[serde(default)]
    pub extra_ca: Vec<PathBuf>,
    /// Trust only `extra_ca`.
    #[serde(default)]
    pub exclusive: bool,
    /// PEM file with a client certificate chain and key.
    pub client_identity: Option<PathBuf>,
}

/// An NDJSON file sink.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileSinkSection {
    /// Live file.
    pub path: PathBuf,
    /// Rotate past this size.
    #[serde(default = "default_rotate_bytes")]
    pub max_bytes: u64,
    /// Rotated files kept.
    #[serde(default = "default_keep")]
    pub keep: u32,
}

/// A config that cannot be used, and where.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file is not valid YAML or does not fit the schema.
    #[error(transparent)]
    Parse(#[from] scalo::yaml::YamlError),
    /// Keys the schema does not have.
    #[error("{file}: unknown keys: {}", keys.join(", "))]
    UnknownKeys {
        /// The file.
        file: String,
        /// Each key's path.
        keys: Vec<String>,
    },
    /// A value that parses but cannot work.
    #[error("{file}: {key}: {message}")]
    Invalid {
        /// The file.
        file: String,
        /// The key's path.
        key: String,
        /// What is wrong.
        message: String,
    },
}

impl AgentConfig {
    /// Reads and checks the config file at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] naming the file, and the line or key where it can.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let loaded = scalo::yaml::from_path_reporting::<Self>(path, scalo::yaml::Profile::Config)?;
        let file = path.display().to_string();
        if !loaded.unknown_keys.is_empty() {
            return Err(ConfigError::UnknownKeys {
                file,
                keys: loaded.unknown_keys,
            });
        }
        let mut config = loaded.value;
        config.validate(&file)?;
        config.resolve_secrets(&file)?;
        Ok(config)
    }

    /// Checks what parsing cannot.
    fn validate(&self, file: &str) -> Result<(), ConfigError> {
        let invalid = |key: String, message: String| ConfigError::Invalid {
            file: file.to_owned(),
            key,
            message,
        };
        let sources = self.sources.as_deref().unwrap_or_default();
        if self.sources.is_some() && sources.is_empty() {
            return Err(invalid(
                "sources".into(),
                "an empty list collects nothing: leave `sources` out to detect them".into(),
            ));
        }
        let mut names = HashSet::new();
        for (i, source) in sources.iter().enumerate() {
            let key = format!("sources[{i}]");
            if source.name().is_empty() || !names.insert(source.name()) {
                return Err(invalid(
                    format!("{key}.name"),
                    format!("`{}` is empty or used twice", source.name()),
                ));
            }
            match source {
                SourceSection::File(f) => {
                    if f.paths.is_empty() {
                        return Err(invalid(
                            format!("{key}.paths"),
                            "at least one path is needed".into(),
                        ));
                    }
                    for (j, pattern) in f.include.iter().chain(&f.exclude).enumerate() {
                        Regex::new(pattern).map_err(|e| {
                            invalid(format!("{key}.include/exclude[{j}]"), e.to_string())
                        })?;
                    }
                    for (j, pattern) in f.paths.iter().enumerate() {
                        glob::Pattern::new(pattern)
                            .map_err(|e| invalid(format!("{key}.paths[{j}]"), e.to_string()))?;
                    }
                }
                SourceSection::WindowsEventLog(w) => {
                    if w.channel.is_some() == w.query_list.is_some() {
                        return Err(invalid(
                            key,
                            "give exactly one of `channel` and `query_list`".into(),
                        ));
                    }
                }
            }
        }
        self.validate_discover(&invalid)?;
        match &self.sink {
            SinkSection::Http(h) => {
                if h.endpoints.is_empty() {
                    return Err(invalid(
                        "sink.endpoints".into(),
                        "at least one endpoint is needed".into(),
                    ));
                }
                for (i, e) in h.endpoints.iter().enumerate() {
                    if !(e.url.starts_with("https://") || e.url.starts_with("http://")) {
                        return Err(invalid(
                            format!("sink.endpoints[{i}].url"),
                            format!("`{}` is not an http(s) URL", e.url),
                        ));
                    }
                }
            }
            SinkSection::Syslog(s) => {
                let ok_address = s
                    .address
                    .rsplit_once(':')
                    .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok());
                if !ok_address {
                    return Err(invalid(
                        "sink.address".into(),
                        format!("`{}` is not host:port", s.address),
                    ));
                }
                if s.facility > 23 {
                    return Err(invalid(
                        "sink.facility".into(),
                        format!("{} is not a facility: 0 to 23", s.facility),
                    ));
                }
                if s.max_message_bytes < 480 {
                    return Err(invalid(
                        "sink.max_message_bytes".into(),
                        "RFC 5424 receivers take 480 bytes at least".into(),
                    ));
                }
                if s.transport == SyslogTransport::Tcp && !s.tls.is_default() {
                    return Err(invalid(
                        "sink.tls".into(),
                        "TLS settings need `transport: tls`".into(),
                    ));
                }
            }
            SinkSection::File(_) => {}
        }
        Ok(())
    }

    fn validate_discover(
        &self,
        invalid: &dyn Fn(String, String) -> ConfigError,
    ) -> Result<(), ConfigError> {
        let d = &self.discover;
        let known = |id: &str| crate::discover::catalogue_entry(id).is_some();
        let listed = match &d.services {
            ServiceSelection::List(ids) => ids.as_slice(),
            ServiceSelection::Keyword(_) => &[],
        };
        for (key, ids) in [
            ("discover.services", listed),
            ("discover.exclude", &d.exclude),
        ] {
            if let Some(id) = ids.iter().find(|id| !known(id)) {
                return Err(invalid(
                    key.into(),
                    format!("`{id}` is not in the service catalogue"),
                ));
            }
        }
        for (id, fixed) in &d.overrides {
            if !known(id) {
                return Err(invalid(
                    format!("discover.overrides.{id}"),
                    format!("`{id}` is not in the service catalogue"),
                ));
            }
            for (j, pattern) in fixed.paths.iter().enumerate() {
                glob::Pattern::new(pattern).map_err(|e| {
                    invalid(format!("discover.overrides.{id}.paths[{j}]"), e.to_string())
                })?;
            }
        }
        if d.is_on() && d.rescan_secs < 10 {
            return Err(invalid(
                "discover.rescan_secs".into(),
                "rescan at most every 10 seconds".into(),
            ));
        }
        Ok(())
    }

    /// Reads each credential the config names by file.
    fn resolve_secrets(&mut self, file: &str) -> Result<(), ConfigError> {
        let SinkSection::Http(http) = &mut self.sink else {
            return Ok(());
        };
        for (i, endpoint) in http.endpoints.iter_mut().enumerate() {
            endpoint
                .auth
                .resolve()
                .map_err(|message| ConfigError::Invalid {
                    file: file.to_owned(),
                    key: format!("sink.endpoints[{i}].auth"),
                    message,
                })?;
        }
        Ok(())
    }

    /// The pipeline tuning.
    #[must_use]
    pub fn pipeline_config(&self) -> PipelineConfig {
        let p = &self.pipeline;
        PipelineConfig {
            max_events: p.max_events.max(1),
            max_bytes: p.max_bytes.max(1),
            max_wait: Duration::from_millis(p.max_wait_ms),
            attempt_timeout: Duration::from_millis(p.attempt_timeout_ms.max(1)),
            backoff_max: Duration::from_secs(p.backoff_max_secs.max(1)),
            labels: Labels {
                tags: self.agent.tags.clone(),
                fields: self.agent.fields.clone(),
            },
            ..PipelineConfig::default()
        }
    }

    /// The reject file, beside the cursors under `state_dir`.
    #[must_use]
    pub fn reject_file(state_dir: &Path) -> NdjsonFile {
        NdjsonFile::new(
            state_dir.join("rejects.ndjson"),
            Rotation {
                max_bytes: 100 << 20,
                keep: 5,
            },
        )
    }

    /// Where cursors are stored under `state_dir`.
    #[must_use]
    pub fn cursor_dir(state_dir: &Path) -> PathBuf {
        state_dir.join("cursors")
    }
}

impl FileSection {
    /// A source reading `paths` with every other setting at its default.
    #[must_use]
    pub fn new(name: impl Into<String>, paths: Vec<String>) -> Self {
        Self {
            name: name.into(),
            paths,
            include: Vec::new(),
            exclude: Vec::new(),
            start: StartSection::default(),
            poll_ms: default_poll_ms(),
            scan_ms: default_scan_ms(),
            max_line_bytes: default_max_line_bytes(),
            follow_symlinks: false,
            ignore_older_secs: None,
            clean_removed_secs: default_clean_removed_secs(),
            encoding: EncodingSection::default(),
            identity: IdentitySection::default(),
        }
    }

    /// The source settings, stamped with this host and agent.
    ///
    /// # Panics
    ///
    /// Never for a config that passed [`AgentConfig::load`], which compiled every pattern.
    #[must_use]
    #[allow(clippy::expect_used, reason = "patterns were compiled by validate")]
    pub fn to_tail_config(&self, host: &Host, agent: &AgentInfo) -> FileTailConfig {
        let compile = |p: &String| Regex::new(p).expect("validated at load");
        FileTailConfig {
            name: self.name.clone(),
            paths: self.paths.clone(),
            include: self.include.iter().map(compile).collect(),
            exclude: self.exclude.iter().map(compile).collect(),
            poll: Duration::from_millis(self.poll_ms.max(10)),
            scan: Duration::from_millis(self.scan_ms.max(self.poll_ms).max(10)),
            start: match self.start {
                StartSection::Now => Start::Now,
                StartSection::Oldest => Start::Oldest,
            },
            max_line_bytes: self.max_line_bytes.max(2),
            release_after_idle_polls: 30,
            links: if self.follow_symlinks {
                Links::Follow
            } else {
                Links::Skip
            },
            ignore_older: self.ignore_older_secs.map(Duration::from_secs),
            clean_removed: Duration::from_secs(self.clean_removed_secs),
            encoding: match self.encoding {
                EncodingSection::Auto => Encoding::Auto,
                EncodingSection::Utf8 => Encoding::Utf8,
                EncodingSection::Utf16Le => Encoding::Utf16Le,
                EncodingSection::Utf16Be => Encoding::Utf16Be,
            },
            identity: match self.identity {
                IdentitySection::Auto => Identity::Auto,
                IdentitySection::Native => Identity::Native,
                IdentitySection::Fingerprint => Identity::Fingerprint,
            },
            host: host.clone(),
            agent: agent.clone(),
        }
    }
}

impl HttpSection {
    /// The sink settings.
    #[must_use]
    pub fn to_sink_config(&self) -> HttpSinkConfig {
        let endpoints = self
            .endpoints
            .iter()
            .map(|e| Endpoint {
                url: e.url.clone(),
                auth: match &e.auth {
                    AuthSection::None => Auth::None,
                    AuthSection::Basic { user, password, .. } => Auth::Basic {
                        user: user.clone(),
                        password: password.clone().unwrap_or_default(),
                    },
                    AuthSection::Bearer { token, .. } => {
                        Auth::Bearer(token.clone().unwrap_or_default())
                    }
                },
            })
            .collect();
        HttpSinkConfig {
            endpoints,
            body: match self.body {
                BodySection::Events => Body::EventsObject,
                BodySection::Array => Body::Array,
                BodySection::Ndjson => Body::Ndjson,
            },
            gzip: self.gzip,
            delivered_status: self.delivered_status.clone(),
            headers: self
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            tls: self.tls.to_settings(),
            proxy: match self.proxy.as_str() {
                "none" => ProxySetting::None,
                "system" => ProxySetting::System,
                url => ProxySetting::Url(url.to_owned()),
            },
        }
    }
}

fn duration_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

const fn default_poll_ms() -> u64 {
    1000
}

const fn default_scan_ms() -> u64 {
    10_000
}

const fn default_clean_removed_secs() -> u64 {
    72 * 3600
}

const fn default_max_line_bytes() -> usize {
    1 << 20
}

const fn default_true() -> bool {
    true
}

fn default_delivered_status() -> Vec<u16> {
    vec![200, 201, 204]
}

fn default_proxy() -> String {
    "none".into()
}

const fn default_rotate_bytes() -> u64 {
    100 << 20
}

const fn default_keep() -> u32 {
    5
}

const fn default_facility() -> u8 {
    16
}

const fn default_max_message_bytes() -> usize {
    64 * 1024
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(text: &str) -> Result<AgentConfig, ConfigError> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.yaml");
        std::fs::write(&path, text).unwrap();
        AgentConfig::load(&path)
    }

    const GOOD: &str = "state_dir: /var/lib/hyperi-agent
sources:
  - type: file
    name: syslog
    paths: ['/var/log/*.log']
    exclude: ['^debug']
  - type: windows_event_log
    name: default
    query_list: 'C:\\ProgramData\\HyperI\\Agent\\queries.xml'
    optional_channels: ['Microsoft-Windows-Sysmon/Operational', 'ForwardedEvents']
sink:
  type: http
  endpoints:
    - url: https://hub.example/ingest
      auth: { type: bearer, token: abc }
    - url: https://backup.example/ingest
";

    #[test]
    fn a_good_file_loads_with_its_defaults() {
        let config = load(GOOD).unwrap();
        assert_eq!(config.sources.as_ref().map(Vec::len), Some(2));
        let SinkSection::Http(http) = &config.sink else {
            panic!("not http")
        };
        let sink = http.to_sink_config();
        assert_eq!(sink.endpoints.len(), 2);
        assert_eq!(sink.delivered_status, vec![200, 201, 204]);
        assert!(sink.gzip);
        assert_eq!(sink.proxy, ProxySetting::None);
        assert_eq!(config.pipeline_config().max_events, 500);
        assert!(!config.discover.is_on(), "discovery is opt-in");
        assert_eq!(config.discover.rescan_secs, 300);

        let listed = load(&GOOD.replace(
            "state_dir:",
            "discover: { services: [iis, mssql], overrides: { mssql: { config: 'D:\\x.ini' } } }\nstate_dir:",
        ))
        .unwrap();
        assert!(listed.discover.selects("mssql") && listed.discover.lists("iis"));
        assert!(!listed.discover.selects("exchange"));
        let all = load(&GOOD.replace(
            "state_dir:",
            "discover: { services: all, exclude: [exchange] }\nstate_dir:",
        ))
        .unwrap();
        assert!(all.discover.selects("iis") && !all.discover.selects("exchange"));
        assert!(!all.discover.lists("iis"), "all names no service itself");
    }

    #[test]
    fn each_bad_config_names_what_is_wrong() {
        let cases: &[(&str, &str)] = &[
            (&GOOD.replace("exclude:", "exlude:"), "exlude"),
            (
                &GOOD.replace("state_dir:", "statedir: /x\nstate_dir:"),
                "statedir",
            ),
            (&GOOD.replace("type: file", "type: journald"), "journald"),
            (
                &GOOD.replace("'^debug'", "'(unclosed'"),
                "sources[0].include/exclude[0]",
            ),
            (
                &GOOD.replace("name: default", "name: syslog"),
                "sources[1].name",
            ),
            (
                &GOOD.replace("query_list:", "channel: Security\n    query_list:"),
                "exactly one of",
            ),
            (
                &GOOD.replace("https://hub.example", "ftp://hub.example"),
                "sink.endpoints[0].url",
            ),
            (
                &GOOD.replace("token: abc", "token: abc, token_file: /x"),
                "exactly one of `token` and `token_file`",
            ),
            (
                &GOOD.replace("type: bearer, token: abc", "type: basic, user: u"),
                "exactly one of `password` and `password_file`",
            ),
            (
                &GOOD.replace("token: abc", "token_file: /no/such/token"),
                "sink.endpoints[0].auth",
            ),
            (
                "state_dir: /x\nsources: []\nsink: { type: file, path: /x/out.ndjson }\n",
                "empty list collects nothing",
            ),
            (
                &GOOD.replace("state_dir:", "discover: { services: [iis, mysqll] }\nstate_dir:"),
                "discover.services",
            ),
            (
                &GOOD.replace(
                    "state_dir:",
                    "discover: { services: all, exclude: [exchnage] }\nstate_dir:",
                ),
                "discover.exclude",
            ),
            (
                &GOOD.replace(
                    "state_dir:",
                    "discover: { services: all, overrides: { webserver: { paths: ['/x'] } } }\nstate_dir:",
                ),
                "discover.overrides.webserver",
            ),
            (
                &GOOD.replace("state_dir:", "discover: { services: all, rescan_secs: 1 }\nstate_dir:"),
                "discover.rescan_secs",
            ),
            (
                &GOOD.replace("state_dir:", "discover: { services: some }\nstate_dir:"),
                "`none`, `all` or a list of service ids",
            ),
        ];
        for (text, needle) in cases {
            let err = load(text).expect_err(needle).to_string();
            assert!(err.contains(needle), "wanted `{needle}` in: {err}");
            assert!(
                err.contains("agent.yaml"),
                "error does not name the file: {err}"
            );
        }
    }

    #[test]
    fn a_parse_error_carries_its_line() {
        let err = load(&GOOD.replace(
            "    paths: ['/var/log/*.log']",
            "    paths: ['/var/log/*.log'",
        ))
        .unwrap_err();
        let ConfigError::Parse(yaml) = err else {
            panic!("not a parse error: {err}")
        };
        assert!(yaml.line.is_some(), "no line in {yaml}");
    }

    #[test]
    fn tags_and_fields_reach_the_pipeline() {
        let config = load(&GOOD.replace(
            "state_dir:",
            "agent: { tags: [site-a, dc], fields: { team: soc, tier: 1 } }\nstate_dir:",
        ))
        .unwrap();
        let labels = config.pipeline_config().labels;
        assert_eq!(labels.tags, vec!["site-a", "dc"]);
        assert_eq!(labels.fields["team"], "soc");
        assert_eq!(labels.fields["tier"], 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_token_file_only_the_agent_can_read_is_used() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("token");
        std::fs::write(&token, "from-file\n").unwrap();
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        let text = GOOD.replace("token: abc", &format!("token_file: '{}'", token.display()));
        let config = load(&text).unwrap();
        let SinkSection::Http(http) = &config.sink else {
            panic!("not http")
        };
        let Auth::Bearer(read) = &http.to_sink_config().endpoints[0].auth else {
            panic!("not bearer")
        };
        assert_eq!(read, "from-file");

        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load(&text).unwrap_err().to_string();
        assert!(err.contains("sink.endpoints[0].auth"), "{err}");
    }

    #[test]
    fn credentials_never_reach_debug_output() {
        let config = load(GOOD).unwrap();
        let text = format!("{config:?}");
        assert!(!text.contains("abc"), "token in Debug output: {text}");
    }

    /// `HYPERI_AGENT_WRITE_SCHEMA=1` rewrites the committed schema from these types.
    #[test]
    fn the_committed_config_schema_matches_the_code() {
        let schema = schemars::schema_for!(AgentConfig);
        let text = serde_json::to_string_pretty(&schema).unwrap() + "\n";
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schema/agent-config.schema.json");
        if std::env::var_os("HYPERI_AGENT_WRITE_SCHEMA").is_some() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &text).unwrap();
        }
        // A Windows checkout can turn the committed LF endings into CRLF.
        let committed = std::fs::read_to_string(&path)
            .unwrap_or_default()
            .replace("\r\n", "\n");
        let first_difference = committed
            .lines()
            .zip(text.lines())
            .position(|(a, b)| a != b);
        assert!(
            committed == text,
            "schema/agent-config.schema.json is stale from line {:?}: run this test with \
             HYPERI_AGENT_WRITE_SCHEMA=1",
            first_difference.map(|n| n + 1)
        );
    }
}
