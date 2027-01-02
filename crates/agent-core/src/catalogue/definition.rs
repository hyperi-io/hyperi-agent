// Project:   hyperi-agent
// File:      crates/agent-core/src/catalogue/definition.rs
// Purpose:   The shape of a service definition, and the checks parsing cannot make
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The shape of a service definition: one YAML file per service.
//!
//! A definition answers the three discovery steps as data: probes for step 1, config lookups
//! for step 2, and for step 3 a shared parser, selectors that read values out of the config,
//! and rules and templates that turn those values into sources. A template is text in which
//! `{name}` is a named value, `{value}` the value a log's `each` read, `{copy}` the copy being
//! read, `{config}` its config and `{config_dir}` the folder of that.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::config::{EncodingSection, FilterSection, FormatSection, MultilineSection};

/// One service.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    /// Used in config and in source names: lower case letters, digits and `-`, with no `-` first.
    /// A Linux and a Windows definition can share an id, as `docker` does.
    pub id: String,
    /// For people.
    pub name: String,
    /// The OS that runs it.
    pub os: Os,
    /// Step 1: it is installed when any one of these holds. Left out, `copies` or the handler
    /// decides.
    #[serde(default)]
    pub installed: Vec<InstallCheck>,
    /// Several installs of one service, each read as its own source. Windows takes only
    /// `registry_values`.
    #[serde(default)]
    pub copies: Option<Copies>,
    /// Step 2: the first of these that resolves is the config. Left out, there is none.
    #[serde(default)]
    pub config: Vec<ConfigLookup>,
    /// Linux accounts besides root and the agent's own that may own the config and the folders
    /// above it, such as the account the service runs as. A file the strict check refuses is
    /// tried once for each, in order, and an account the host doesn't have is passed over.
    #[serde(default)]
    pub config_owners: Vec<String>,
    /// Which shared parser reads the config. Windows takes only `none`, `xml`, `json` or `ldif`.
    #[serde(default)]
    pub format: ConfigFormat,
    /// Values read once per copy, used as `{name}` in templates. A template also has `{value}`,
    /// what `each` read, `{copy}`, the copy being read, `{config}`, its config, and
    /// `{config_dir}`, the folder of that.
    #[serde(default)]
    pub values: BTreeMap<String, Lookup>,
    /// Code this build holds that reads the logs in place of `logs`, and may list the copies and
    /// find their configs where `installed` and `config` can't.
    #[serde(default)]
    pub handler: Option<String>,
    /// Step 3: the logs. Needed unless `handler` is given, and left out when it is.
    #[serde(default)]
    pub logs: Vec<Log>,
    /// The profile a part's `profiles` apply when `discover.overrides.<id>.profile` names none.
    #[serde(default)]
    pub default_profile: Option<String>,
    /// Where its metrics are read, when `metrics.services.enabled` is on. Left out, it has none.
    #[serde(default)]
    pub metrics: Option<MetricsFrom>,
}

/// Where a service's metrics are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MetricsFrom {
    /// The `stub_status` page an nginx config serves. Linux only, and needs `config`.
    StubStatus,
    /// The `server-status` page an Apache config serves. Linux only, and needs `config`.
    ServerStatus,
    /// The performance counters of IIS. Windows only, without `copies`.
    Iis,
    /// The performance counters of the SQL Server instance the copy is. Windows only, and needs `copies`.
    SqlServer,
}

impl Definition {
    /// Every profile name a log of this definition has, sorted.
    #[must_use]
    pub fn profile_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .logs
            .iter()
            .flat_map(|log| log.profiles.keys().map(String::as_str))
            .collect();
        names.sort_unstable();
        names.dedup();
        names
    }
}

/// An OS a definition is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Os {
    /// Linux.
    Linux,
    /// Windows.
    Windows,
}

impl Os {
    /// As written in a definition.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }
}

/// A step 1 probe: true or false.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum InstallCheck {
    /// A file or folder exists at this path.
    File(String),
    /// A folder or file exists at this path.
    Dir(String),
    /// A systemd unit file exists.
    Unit(String),
    /// A Windows service is registered.
    Service(String),
    /// A registry key exists.
    RegistryKey(String),
    /// A registry key has a value of this name.
    RegistryValue {
        /// The key, under `HKLM`.
        key: String,
        /// The value's name.
        name: String,
    },
}

/// Where the copies of a service are listed.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Copies {
    /// Each path one of these globs matches is a copy, and `{copy}` is that path.
    Glob(#[schemars(length(min = 1))] Vec<CopyGlob>),
    /// Each string value of a registry key is a copy: its name names the copy, and `{copy}` is
    /// its data.
    RegistryValues(String),
}

/// A glob that lists copies, and what it names each.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CopyGlob {
    /// An absolute glob.
    pub pattern: String,
    /// The copy's name: `{1}`, `{2}` are what the first and second part of the path with a
    /// wildcard matched.
    pub instance: String,
    /// An absolute glob of paths `pattern` matches that are no copy, such as the config a
    /// removed one leaves.
    #[serde(default)]
    pub except: Option<String>,
}

/// A step 2 lookup. Only `{copy}` is filled in: in a path, a unit name, a registry key and the
/// `file` of `unit_arg`.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ConfigLookup {
    /// A file, when it exists. On Windows `%VAR%` is filled in.
    File(String),
    /// A file the service may not have: when it is absent it is still the config, holding
    /// nothing, so each value takes its default. On Windows `%VAR%` is filled in.
    OptionalFile(String),
    /// With `format: ini` or `keyvalue`: files read in this order as one config, any of which the
    /// service may not have.
    OptionalFiles(#[schemars(length(min = 1))] Vec<String>),
    /// The absolute path after `flag` in the `ExecStart` of the first of `unit` that names one,
    /// joined with `file` when given. Where a boot starts any of the units, only those are tried.
    UnitArg {
        /// The unit, or the units to try in order.
        unit: OneOrMany,
        /// Such as `-c`, `--config`, or several.
        flag: OneOrMany,
        /// A file name under the folder the flag names.
        #[serde(default)]
        file: Option<String>,
        /// With `format: keyvalue`: read the file each use of the flag names, in order, and in a
        /// folder those this glob names, such as `*.cfg`. Left out, only the first use is read.
        #[serde(default)]
        every: Option<String>,
    },
    /// The first variable of `var` set in the `Environment` or an `EnvironmentFile` of the first
    /// of `unit` that sets one, joined with `file` when given. The file wins over `Environment`.
    /// Where a boot starts any of the units, only those are tried.
    UnitEnv {
        /// The unit, or the units to try in order.
        unit: OneOrMany,
        /// The variable, or those to try in order in each unit.
        var: OneOrMany,
        /// A file name under the folder the variable names.
        #[serde(default)]
        file: Option<String>,
    },
    /// A path held in a registry string value, `%VAR%` expanded, trailing `\` and `/` dropped.
    Registry {
        /// The key, under `HKLM`.
        key: String,
        /// The value's name.
        name: String,
        /// Endings the path may have, without regard to case, such as `\bin`: the first that
        /// does is removed.
        #[serde(default)]
        strip_suffix: Vec<String>,
    },
    /// A registry key, read by `registry` selectors.
    RegistryKey(String),
}

/// The shared parsers. Each follows the includes its format has, each file held to the trust
/// check.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConfigFormat {
    /// Nothing is parsed.
    #[default]
    None,
    /// Brace blocks and `include`, as nginx writes them. Read by `directive`.
    Nginx,
    /// `name = value`, `name: value` or `name value` lines, comments that start a line with `#`, and `include`,
    /// `!include` or `!include_try` lines. A line inside a `{ }` block is not read. Read by
    /// `setting`.
    Keyvalue,
    /// `[section]` headers, `name = value` lines, `#` and `;` comments, a `#` comment after a space,
    /// a `loose-` prefix on a name, and `!include` and `!includedir` (its `*.cnf` files). Read by
    /// `setting`.
    Ini,
    /// Apache httpd: `Include` and `IncludeOptional` with globs, read against `ServerRoot`,
    /// `Define` and `${NAME}`, and the `export` lines of an `envvars` file beside the config.
    /// `<Section>` lines are skipped and what is inside them is read. Read by `setting`.
    Apache,
    /// lighttpd: `name = value`, `+=` and `:=`, a value joined with `+` from strings and the names
    /// set before it, and `include`. What is inside a condition is read too. A value built from
    /// anything else stays as written, and `include_shell` isn't run. Read by `setting`.
    Lighttpd,
    /// XML: each element is a setting named by its `name` attribute or else its tag, valued by
    /// its `value` attribute, its own text or its `Value` child's text. An element with no value
    /// is not a setting. Read by `setting`.
    Xml,
    /// A JSON object: each string, number or boolean in it, at any depth, is a setting named
    /// by the nearest key above it. Read by `setting`.
    Json,
    /// LDIF: `name: value` lines, where one that starts with a space carries on the line above, and
    /// `name:: value` holds base64. Read by `setting`.
    Ldif,
    /// A YAML mapping, read as `json` is, then each `.yaml` and `.yml` file in `<config>.d` by
    /// name. A key there replaces an earlier one, and `key+` adds to it. Read by `setting`.
    Yaml,
}

/// A selector, what is done with what it reads, and in a `when`, the test.
///
/// Exactly one selector is given: `directive`, `setting`, `unit_arg`, `registry`,
/// `registry_matching`, `registry_dword`, `env`, `const`, `path`, `value` or `host`. `value` is for `each`, `when` and
/// `when_any`, and its default and transforms go on the named value. A `setting` name matches without regard to case, `-`, `_` and spaces,
/// and a `section` name without regard to case.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is a key a definition may set"
)]
pub struct Lookup {
    /// A brace format statement: its first word after the name.
    pub directive: Option<String>,
    /// With `directive`: the blocks it must sit in, outermost first.
    #[serde(default)]
    pub parents: Vec<String>,
    /// A `keyvalue`, `ini`, `apache`, `lighttpd`, `xml`, `json`, `ldif` or `yaml` setting.
    pub setting: Option<String>,
    /// With `setting`: the `ini` section it must sit in, or the sections it may.
    pub section: Option<OneOrMany>,
    /// Each argument a flag has in the start command of the service's systemd units.
    pub unit_arg: Option<UnitFlag>,
    /// A string value of the registry key step 2 found.
    pub registry: Option<String>,
    /// Every string value of the registry key step 2 found whose name fits this glob, without
    /// regard to case, in name order with a trailing number counted as a number.
    pub registry_matching: Option<String>,
    /// A `DWORD` value of the registry key step 2 found, in decimal.
    pub registry_dword: Option<String>,
    /// With `registry` or `registry_dword`: this key in place of the one step 2 found. It is
    /// under `HKLM`, or under `HKU` when it starts with `HKU\`.
    pub registry_key: Option<String>,
    /// An environment variable of the agent's process.
    pub env: Option<String>,
    /// Fixed text.
    #[serde(rename = "const")]
    pub constant: Option<Scalar>,
    /// A template, as the text it renders to.
    pub path: Option<String>,
    /// A named value.
    pub value: Option<String>,
    /// The host's name as the system gives it: `name` whole, or `short`, up to its first `.`.
    pub host: Option<HostName>,
    /// Used when the selector reads nothing. It may be a template.
    pub default: Option<Scalar>,
    /// With `directive` and `default`: the blocks, outermost first, straight inside which the
    /// config sets it. Where a config read whole doesn't, `default` is read too, beside what its
    /// other blocks set.
    pub default_unless_in: Option<Vec<String>>,
    /// Drop what was read up to the last empty value, so an empty last one leaves `default`.
    #[serde(default)]
    pub empty_is_unset: bool,
    /// With `directive` or `setting`: used when the config sets none, the default the config
    /// documents in its comments. A `TAG: <name>` heading, then `Default:`, then a line of the
    /// name and its value, as `squid.conf` writes them.
    #[serde(default)]
    pub documented: bool,
    /// In an `each` that reads the setting itself (not `value`): the character between the items
    /// of a list, each of which is a value.
    pub split: Option<char>,
    /// Keep only this word of the value, counting from 1 and honouring quotes. A value with
    /// fewer words becomes empty.
    #[schemars(range(min = 1))]
    pub word: Option<usize>,
    /// Prefixes the value may start with, the first that does is removed.
    #[serde(default)]
    pub strip_prefix: Vec<String>,
    /// Prefixes the value must start with: the first that does is removed, and a value that
    /// starts with none becomes empty, so a list of arguments yields only one flag's value. A
    /// value that starts with a `strip_prefix` is kept too.
    #[serde(default)]
    pub require_prefix: Vec<String>,
    /// Template or templates: a relative path is read against the first one that sets a value.
    /// With several, the first whose folder for the path exists on this host.
    pub relative_to: Option<OneOrMany>,
    /// Fill in `%VAR%` on Windows and `$VAR` on Linux from the agent's environment.
    #[serde(default)]
    pub expand_env: bool,
    /// With `format: keyvalue` or `ini`: fill in `$name` and `${name}` from the config's own
    /// settings, and then those in what they hold.
    #[serde(default)]
    pub expand_settings: bool,
    /// Variables the service fills in at run time, which become `*` where the value is used.
    pub variables: Option<Variables>,
    /// With `setting`: this text in the value stands for the name of the section it's in, such as
    /// `$pool`.
    pub section_as: Option<String>,
    /// In a `when`: the value is `on` (on, yes, true or 1), `off`, `enabled`, `set`, `unset` or
    /// `existing` (a file or folder this host has).
    pub is: Option<Is>,
    /// In a `when`: the value is this, without regard to case.
    pub equals: Option<Scalar>,
    /// In a `when`: the value holds this, without regard to case.
    pub contains: Option<String>,
    /// In a `when`: the value is unset or not this, without regard to case.
    pub not: Option<Scalar>,
}

/// A flag in the `ExecStart` of a service's systemd units.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnitFlag {
    /// The unit, or several, each read where this host has it.
    pub unit: OneOrMany,
    /// Such as `--data-dir`, or several of one meaning.
    pub flag: OneOrMany,
}

/// How much of the host's name a `host` lookup reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HostName {
    /// The whole name.
    Name,
    /// Up to the first `.`.
    Short,
}

/// What `is` tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Is {
    /// On, yes, true or 1.
    On,
    /// Off, no, false or 0.
    Off,
    /// On, or set with no value, as a flag option is.
    Enabled,
    /// A path that exists on this host.
    Existing,
    /// Read and not empty.
    Set,
    /// Not read, or empty.
    Unset,
}

/// Variables a service fills in when it writes a log, as in nginx's `$host` or PostgreSQL's
/// `%Y`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Variables {
    /// `$name` and `${name}`.
    Dollar,
    /// `%x`.
    Percent,
}

/// Text, a number or a flag, as YAML writes them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum Scalar {
    /// A number.
    Number(i64),
    /// A flag.
    Flag(bool),
    /// Text.
    Text(String),
}

impl Scalar {
    /// As text.
    #[must_use]
    pub fn text(&self) -> String {
        match self {
            Self::Number(n) => n.to_string(),
            Self::Flag(b) => b.to_string(),
            Self::Text(t) => t.clone(),
        }
    }
}

/// A log: one source template.
///
/// It reads either each value `each` selects, through `rules` or `file`, or the fixed `file`,
/// `journal` or `eventlog` it names.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Log {
    /// The label in the source name, `<id>-<part>`, or `<id>-<instance>-<part>` for a copy:
    /// lower case letters, digits, `-` and `_`.
    pub part: String,
    /// Selects the values the log is built from, in the config's order.
    pub each: Option<Lookup>,
    /// With `each`: the first rule whose `match` fits the value decides.
    #[serde(default)]
    pub rules: Vec<Rule>,
    /// The log is read only when every one of these holds.
    #[serde(default)]
    pub when: Vec<Lookup>,
    /// The log is read only when at least one of these holds.
    #[serde(default)]
    pub when_any: Vec<Lookup>,
    /// File globs, as templates.
    #[serde(default)]
    pub file: Option<OneOrMany>,
    /// The journal of the service's units that `installed` names.
    #[serde(default)]
    pub journal: bool,
    /// An Event Log channel.
    pub eventlog: Option<EventLog>,
    /// With a file: keep only lines matching one of these regular expressions.
    #[serde(default)]
    pub include: Vec<String>,
    /// With a file: drop lines matching any of these regular expressions.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// With a file: lines joined into records.
    pub multiline: Option<MultilineSection>,
    /// With a file: how a record is split into fields.
    pub fields: Option<FormatSection>,
    /// In a site's own definition: what kind of log it is, sent as `_tags.hyperi.dataset`. Up to
    /// 32 lower case letters, digits, `.`, `_` and `-`, not starting `hyperi.`. Left out, it is
    /// `custom.file`.
    #[serde(default)]
    pub dataset: Option<String>,
    /// With a file: its character encoding, where it is not UTF-8.
    pub encoding: Option<EncodingSection>,
    /// With a `windows-dns-debug` format: a template that renders to the order of the date, or
    /// to a date pattern such as `d/MM/yyyy` whose d, M and y letters give it.
    #[serde(default)]
    pub date_order: Option<String>,
    /// The source's default filter rules. `discover.overrides.<id>.filters` replaces them.
    #[serde(default)]
    pub filters: Vec<FilterSection>,
    /// Named sets of filter rules, chosen by `discover.overrides.<id>.profile` or else the
    /// definition's `default_profile`. A chosen profile this log has replaces `filters`.
    #[serde(default)]
    pub profiles: BTreeMap<String, Vec<FilterSection>>,
}

impl Log {
    /// The filter rules for `profile`: its own when this log has it, else `filters`.
    #[must_use]
    pub fn rules(&self, profile: Option<&str>) -> &[FilterSection] {
        profile
            .and_then(|name| self.profiles.get(name))
            .map_or(self.filters.as_slice(), Vec::as_slice)
    }
}

/// One string or several.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum OneOrMany {
    /// One.
    One(String),
    /// Several.
    Many(Vec<String>),
}

impl OneOrMany {
    /// Each string.
    #[must_use]
    pub fn all(&self) -> &[String] {
        match self {
            Self::One(one) => std::slice::from_ref(one),
            Self::Many(many) => many,
        }
    }
}

/// An Event Log channel.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EventLog {
    /// The channel.
    pub channel: String,
    /// An `XPath` filter.
    #[serde(default)]
    pub query: Option<String>,
    /// A host may lack the channel without it being an error.
    #[serde(default)]
    pub optional: bool,
}

/// Maps a value to an outcome. Exactly one of `file`, `journal`, `skip` and `quiet_skip`.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// A glob the whole value must fit, or several of which one must. Left out, every value fits.
    #[serde(rename = "match")]
    pub pattern: Option<OneOrMany>,
    /// Read the files this template names.
    pub file: Option<String>,
    /// With `file`: where a relative `{value}` is read from, as in a lookup.
    pub relative_to: Option<OneOrMany>,
    /// Read the service's journal, as the `journal` log.
    #[serde(default)]
    pub journal: bool,
    /// Read nothing: `true` says nothing, text says why.
    pub skip: Option<Skip>,
    /// Read nothing, and say why only when the definition finds no log at all, for values that are never
    /// logs, such as a service's other startup arguments.
    pub quiet_skip: Option<String>,
    /// Variables in the value become `*` in `file`.
    pub variables: Option<Variables>,
    /// With `file`: added to a value whose file name has no `.`, as mysqld names its error log.
    pub extension: Option<String>,
}

/// Why a value is not read.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum Skip {
    /// Say nothing.
    Quiet(bool),
    /// Say why, after the value.
    Reason(String),
}

/// What a [`Lookup`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selector<'a> {
    /// A brace statement and the blocks around it.
    Directive(&'a str, &'a [String]),
    /// A setting and the sections it may sit in, any when empty.
    Setting(&'a str, &'a [String]),
    /// The arguments of a flag in a unit's start command.
    UnitArg(&'a UnitFlag),
    /// A registry string value.
    Registry(&'a str),
    /// The registry string values whose names fit a glob.
    RegistryMatching(&'a str),
    /// A registry `DWORD`.
    RegistryDword(&'a str),
    /// An environment variable.
    Env(&'a str),
    /// Fixed text.
    Const(&'a Scalar),
    /// A template.
    Path(&'a str),
    /// A named value.
    Value(&'a str),
    /// The host's name.
    Host(HostName),
}

impl Selector<'_> {
    /// How a report names it.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Directive(name, _)
            | Self::Setting(name, _)
            | Self::Registry(name)
            | Self::RegistryMatching(name)
            | Self::RegistryDword(name)
            | Self::Env(name)
            | Self::Path(name)
            | Self::Value(name) => (*name).to_owned(),
            Self::UnitArg(from) => from.flag.all().first().cloned().unwrap_or_default(),
            Self::Const(text) => text.text(),
            Self::Host(_) => "host".to_owned(),
        }
    }
}

impl Lookup {
    /// The one selector given.
    ///
    /// # Errors
    ///
    /// None or several are given.
    pub fn selector(&self) -> Result<Selector<'_>, String> {
        let given = [
            self.directive
                .as_deref()
                .map(|d| Selector::Directive(d, &self.parents)),
            self.setting.as_deref().map(|s| {
                let sections = self.section.as_ref().map_or(&[][..], OneOrMany::all);
                Selector::Setting(s, sections)
            }),
            self.unit_arg.as_ref().map(Selector::UnitArg),
            self.registry.as_deref().map(Selector::Registry),
            self.registry_matching
                .as_deref()
                .map(Selector::RegistryMatching),
            self.registry_dword.as_deref().map(Selector::RegistryDword),
            self.env.as_deref().map(Selector::Env),
            self.constant.as_ref().map(Selector::Const),
            self.path.as_deref().map(Selector::Path),
            self.value.as_deref().map(Selector::Value),
            self.host.map(Selector::Host),
        ];
        let mut given = given.into_iter().flatten();
        match (given.next(), given.next()) {
            (Some(one), None) => Ok(one),
            (None, _) => Err("names no selector: give one of directive, setting, unit_arg, registry, registry_matching, registry_dword, env, const, path, value, host".into()),
            (Some(_), Some(_)) => Err("names more than one selector".into()),
        }
    }

    /// Whether a `when` test is given.
    #[must_use]
    pub const fn tests(&self) -> bool {
        self.is.is_some() || self.equals.is_some() || self.contains.is_some() || self.not.is_some()
    }
}
