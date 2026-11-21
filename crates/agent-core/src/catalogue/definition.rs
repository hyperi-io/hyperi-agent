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
//! read and `{config_dir}` the folder of its config.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::config::{FormatSection, MultilineSection};

/// One service.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    /// Used in config and in source names: lower case letters, digits and `-`.
    pub id: String,
    /// For people.
    pub name: String,
    /// The OS that runs it.
    pub os: Os,
    /// Step 1: it is installed when any one of these holds. Left out, `copies` decides.
    #[serde(default)]
    pub installed: Vec<InstallCheck>,
    /// Several installs of one service, each read as its own source.
    #[serde(default)]
    pub copies: Option<Copies>,
    /// Step 2: the first of these that resolves is the config. Left out, there is none.
    #[serde(default)]
    pub config: Vec<ConfigLookup>,
    /// Which shared parser reads the config.
    #[serde(default)]
    pub format: ConfigFormat,
    /// Values read once per copy, used as `{name}` in templates.
    #[serde(default)]
    pub values: BTreeMap<String, Lookup>,
    /// Code this build holds that reads the logs in place of `logs`.
    #[serde(default)]
    pub handler: Option<String>,
    /// Step 3: the logs.
    #[serde(default)]
    pub logs: Vec<Log>,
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
    /// A file exists.
    File(String),
    /// A folder exists.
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
    /// Each path a glob matches is a copy, and `{copy}` is that path.
    Glob {
        /// An absolute glob.
        pattern: String,
        /// The copy's name: `{1}`, `{2}` are what the first and second wildcard folder matched.
        instance: String,
    },
    /// Each string value of a registry key is a copy: its name names the copy, and `{copy}` is
    /// its data.
    RegistryValues(String),
}

/// A step 2 lookup. Every string here is a template, rendered as it is.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ConfigLookup {
    /// A file, when it exists.
    File(String),
    /// The path after `flag` in a systemd unit's `ExecStart`.
    UnitArg {
        /// The unit.
        unit: String,
        /// Such as `-c`, `--config`.
        flag: String,
    },
    /// A variable a systemd unit's `Environment` sets, joined with `file` when given.
    UnitEnv {
        /// The unit.
        unit: String,
        /// The variable.
        var: String,
        /// A file name under the folder the variable names.
        #[serde(default)]
        file: Option<String>,
    },
    /// A path held in a registry string value, `%VAR%` expanded.
    Registry {
        /// The key, under `HKLM`.
        key: String,
        /// The value's name.
        name: String,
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
    /// `name = value` or `name value` lines, `#` comments, and `include` or `!include` lines.
    /// Read by `setting`.
    Keyvalue,
    /// `[section]` headers, `name = value` lines, `#` and `;` comments, and `!include` and
    /// `!includedir` (its `*.cnf` files). Read by `setting`.
    Ini,
}

/// A selector, what is done with what it reads, and in a `when`, the test.
///
/// Exactly one selector is given: `directive`, `setting`, `registry`, `registry_dword`, `env`,
/// `const`, or in a `when`, `value`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Lookup {
    /// A brace format statement: its first word after the name.
    pub directive: Option<String>,
    /// With `directive`: the blocks it must sit in, outermost first.
    #[serde(default)]
    pub parents: Vec<String>,
    /// A `keyvalue` or `ini` setting.
    pub setting: Option<String>,
    /// With `setting`: the `ini` section it must sit in.
    pub section: Option<String>,
    /// A string value of the registry key step 2 found.
    pub registry: Option<String>,
    /// A `DWORD` value of the registry key step 2 found, in decimal.
    pub registry_dword: Option<String>,
    /// An environment variable of the agent's process.
    pub env: Option<String>,
    /// Fixed text.
    #[serde(rename = "const")]
    pub constant: Option<Scalar>,
    /// In a `when`: a named value.
    pub value: Option<String>,
    /// Used when the selector reads nothing.
    pub default: Option<Scalar>,
    /// A template: a relative path is read against it.
    pub relative_to: Option<String>,
    /// Fill in `%VAR%` on Windows and `$VAR` on Linux from the agent's environment.
    #[serde(default)]
    pub expand_env: bool,
    /// Variables the service fills in at run time, which become `*` where the value is used.
    pub variables: Option<Variables>,
    /// In a `when`: the value is `on` (on, yes, true or 1), `off`, `set` or `unset`.
    pub is: Option<Is>,
    /// In a `when`: the value is this.
    pub equals: Option<Scalar>,
    /// In a `when`: the value holds this.
    pub contains: Option<String>,
    /// In a `when`: the value is unset or not this.
    pub not: Option<Scalar>,
}

/// What `is` tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Is {
    /// On, yes, true or 1.
    On,
    /// Off, no, false or 0.
    Off,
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
    /// The label in the source name, `<id>-<part>`.
    pub part: String,
    /// Selects the values the log is built from, in the config's order.
    pub each: Option<Lookup>,
    /// With `each`: the first rule whose `match` fits the value decides.
    #[serde(default)]
    pub rules: Vec<Rule>,
    /// The log is read only when every one of these holds.
    #[serde(default)]
    pub when: Vec<Lookup>,
    /// File globs, as templates.
    #[serde(default)]
    pub file: Option<Paths>,
    /// The journal of the service's units that `installed` names.
    #[serde(default)]
    pub journal: bool,
    /// An Event Log channel.
    pub eventlog: Option<EventLog>,
    /// With a file: keep only lines matching one of these.
    #[serde(default)]
    pub include: Vec<String>,
    /// With a file: drop lines matching any of these.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// With a file: lines joined into records.
    pub multiline: Option<MultilineSection>,
    /// With a file: how a record is split into fields.
    pub fields: Option<FormatSection>,
}

/// One glob or several.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum Paths {
    /// One.
    One(String),
    /// Several.
    Many(Vec<String>),
}

impl Paths {
    /// Each glob.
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

/// Maps a value to an outcome. Exactly one of `file`, `journal` and `skip`.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// A glob the whole value must fit. Left out, every value fits.
    #[serde(rename = "match")]
    pub pattern: Option<String>,
    /// Read the files this template names.
    pub file: Option<String>,
    /// Read the service's journal, as the `journal` log.
    #[serde(default)]
    pub journal: bool,
    /// Read nothing: `true` says nothing, text says why.
    pub skip: Option<Skip>,
    /// Variables in the value become `*` in `file`.
    pub variables: Option<Variables>,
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
    /// A setting and its section.
    Setting(&'a str, Option<&'a str>),
    /// A registry string value.
    Registry(&'a str),
    /// A registry `DWORD`.
    RegistryDword(&'a str),
    /// An environment variable.
    Env(&'a str),
    /// Fixed text.
    Const(&'a Scalar),
    /// A named value.
    Value(&'a str),
}

impl Selector<'_> {
    /// How a report names it.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Directive(name, _)
            | Self::Setting(name, _)
            | Self::Registry(name)
            | Self::RegistryDword(name)
            | Self::Env(name)
            | Self::Value(name) => (*name).to_owned(),
            Self::Const(text) => text.text(),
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
            self.setting
                .as_deref()
                .map(|s| Selector::Setting(s, self.section.as_deref())),
            self.registry.as_deref().map(Selector::Registry),
            self.registry_dword.as_deref().map(Selector::RegistryDword),
            self.env.as_deref().map(Selector::Env),
            self.constant.as_ref().map(Selector::Const),
            self.value.as_deref().map(Selector::Value),
        ];
        let mut given = given.into_iter().flatten();
        match (given.next(), given.next()) {
            (Some(one), None) => Ok(one),
            (None, _) => Err("names no selector: give one of directive, setting, registry, registry_dword, env, const".into()),
            (Some(_), Some(_)) => Err("names more than one selector".into()),
        }
    }

    /// Whether a `when` test is given.
    #[must_use]
    pub const fn tests(&self) -> bool {
        self.is.is_some() || self.equals.is_some() || self.contains.is_some() || self.not.is_some()
    }
}
