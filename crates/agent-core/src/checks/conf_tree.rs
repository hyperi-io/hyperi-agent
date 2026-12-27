// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/conf_tree.rs
// Purpose:   A service's config as a tree of settings, with its includes in place
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A service's config as a tree of settings, with its includes in place.
//!
//! A snippet that two servers include counts in both, so its text is parsed and charged each time
//! it is named. The caps are the catalogue's.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::time::Instant;

use serde::Deserialize;

use super::facts::Unreadable;
use crate::catalogue::conf::{
    BadBlocks, MAX_BLOCK_DEPTH, MAX_DEPTH, MAX_FILES, MAX_MATCHES, MAX_TOTAL_BYTES, Node, SEGMENT,
    dir_of, has_wildcard, parse_whole_blocks, resolve, words,
};
use crate::catalogue::{read_for_check, read_public};

/// What the reader opens on a host.
pub trait Files {
    /// A config file of at most 4 MiB, which root or one of `owners` alone can change.
    ///
    /// # Errors
    ///
    /// `NotFound` for none there, `PermissionDenied` for one the agent or none of `owners` can read,
    /// `Untrusted` for one others can change, `TooLarge` past the limit, and `Error` for any other.
    fn text(&self, path: &Path, owners: &[String]) -> Result<String, Unreadable>;

    /// A certificate file, whoever owns it.
    ///
    /// # Errors
    ///
    /// As [`Files::text`], less `Untrusted`.
    fn certificate(&self, path: &Path) -> Result<Vec<u8>, Unreadable>;

    /// The names in a folder, sorted, or None for what is there and is no folder.
    ///
    /// # Errors
    ///
    /// As [`Files::text`], less `Untrusted`.
    fn list(&self, dir: &Path) -> Result<Option<Vec<String>>, Unreadable>;

    /// Whether there is time left to read them in.
    ///
    /// # Errors
    ///
    /// The time for this look has run out.
    fn in_time(&self) -> Result<(), Unreadable> {
        Ok(())
    }
}

/// Most names one folder may hold to be listed.
const MAX_NAMES: usize = 10_000;

/// Most names one config's includes may list in all. Each listing costs one more, so a folder
/// named over and over runs out too.
const MAX_LISTED: usize = 100_000;

/// The files of a host, with [`MAX_LISTED`] names to list between them.
pub(super) struct Counted<'a> {
    files: &'a dyn Files,
    left: Cell<usize>,
}

impl<'a> Counted<'a> {
    pub(super) const fn new(files: &'a dyn Files) -> Self {
        Self {
            files,
            left: Cell::new(MAX_LISTED),
        }
    }

    /// Whether none are left, so that a list says nothing of its folder.
    const fn is_spent(&self) -> bool {
        self.left.get() == 0
    }
}

impl Files for Counted<'_> {
    fn text(&self, path: &Path, owners: &[String]) -> Result<String, Unreadable> {
        self.files.text(path, owners)
    }

    fn certificate(&self, path: &Path) -> Result<Vec<u8>, Unreadable> {
        self.files.certificate(path)
    }

    fn list(&self, dir: &Path) -> Result<Option<Vec<String>>, Unreadable> {
        if self.left.get() == 0 {
            return Err(Unreadable::TooLarge);
        }
        let names = self.files.list(dir);
        let cost = match &names {
            Ok(names) => 1 + names.as_ref().map_or(0, Vec::len),
            Err(Unreadable::TooLarge) => MAX_NAMES,
            Err(_) => 1,
        };
        let left = self.left.get().checked_sub(cost);
        self.left.set(left.unwrap_or_default());
        left.map_or(Err(Unreadable::TooLarge), |_| names)
    }
}

/// The files of the host this process runs on.
#[derive(Debug, Clone, Copy)]
pub struct HostFiles;

impl Files for HostFiles {
    fn text(&self, path: &Path, owners: &[String]) -> Result<String, Unreadable> {
        read_for_check(path, owners).map(String::from_utf8_lossy_owned)
    }

    fn certificate(&self, path: &Path) -> Result<Vec<u8>, Unreadable> {
        read_public(path)
    }

    fn list(&self, dir: &Path) -> Result<Option<Vec<String>>, Unreadable> {
        if !std::fs::metadata(dir)?.is_dir() {
            return Ok(None);
        }
        let entries = std::fs::read_dir(dir)?;
        let name = |entry: std::io::Result<std::fs::DirEntry>| {
            let entry = entry?;
            // A name that isn't UTF-8 can't be given as it is.
            let name = entry.file_name().into_string();
            name.map_err(|_| Unreadable::Error)
        };
        let entries = entries.take(MAX_NAMES + 1);
        let mut names = entries.map(name).collect::<Result<Vec<_>, _>>()?;
        if names.len() > MAX_NAMES {
            return Err(Unreadable::TooLarge);
        }
        names.sort();
        Ok(Some(names))
    }
}

/// A path and the accounts that may own it, as one service can read what another can't.
type Asked = (PathBuf, Vec<String>);
/// The names in a folder, None for a file.
type Listed = Result<Option<Vec<String>>, Unreadable>;

/// The files of a host with each text and folder read once, so all that is told of one config is
/// of the same text, and with nothing read after `ends`.
pub(super) struct Snapshot<'a> {
    files: &'a dyn Files,
    ends: Instant,
    texts: RefCell<BTreeMap<Asked, Result<String, Unreadable>>>,
    folders: RefCell<BTreeMap<PathBuf, Listed>>,
}

impl<'a> Snapshot<'a> {
    pub(super) const fn new(files: &'a dyn Files, ends: Instant) -> Self {
        Self {
            files,
            ends,
            texts: RefCell::new(BTreeMap::new()),
            folders: RefCell::new(BTreeMap::new()),
        }
    }
}

impl Files for Snapshot<'_> {
    fn in_time(&self) -> Result<(), Unreadable> {
        let is_over = Instant::now() >= self.ends;
        (!is_over).then_some(()).ok_or(Unreadable::Timeout)
    }

    fn text(&self, path: &Path, owners: &[String]) -> Result<String, Unreadable> {
        let key = (path.to_path_buf(), owners.to_vec());
        if let Some(held) = self.texts.borrow().get(&key) {
            return held.clone();
        }
        self.in_time()?;
        let text = self.files.text(path, owners);
        let mut texts = self.texts.borrow_mut();
        texts.insert(key, text.clone());
        text
    }

    fn certificate(&self, path: &Path) -> Result<Vec<u8>, Unreadable> {
        self.in_time()?;
        self.files.certificate(path)
    }

    fn list(&self, dir: &Path) -> Result<Option<Vec<String>>, Unreadable> {
        self.in_time()?;
        if let Some(held) = self.folders.borrow().get(dir) {
            return held.clone();
        }
        let names = self.files.list(dir);
        let mut folders = self.folders.borrow_mut();
        folders.insert(dir.to_path_buf(), names.clone());
        names
    }
}

/// How a config is laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Syntax {
    /// Statements that end in `;` and blocks in braces.
    Nginx,
    /// A setting a line and blocks in tags.
    Apache,
    /// `key = value`, as PostgreSQL has it.
    KeyValue,
}

/// How far a setting counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Standing {
    /// It takes the place of the one before.
    Holds,
    /// It is in a block that may not apply, so the one before counts too.
    MayHold,
    /// It is for a folder, a path or a file, so its host's own counts too.
    Beside,
}

/// One use of a setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Given {
    /// Its name in lower case.
    pub name: String,
    pub words: Vec<String>,
    pub standing: Standing,
}

/// The settings of one block, in order, which each block inside it shares.
pub(super) type Level = Rc<Vec<Given>>;

/// A config with everything it includes.
pub(super) struct Tree {
    syntax: Syntax,
    nodes: Vec<Node>,
    /// Each reason a part wasn't read.
    pub faults: Vec<Unreadable>,
    /// The same for what is in Apache's blocks that never apply, which TLS doesn't depend on.
    pub idle_faults: Vec<Unreadable>,
    /// Where a relative path starts.
    pub folder: PathBuf,
    /// The names Apache starts with defined, where the host says so.
    flags: Option<BTreeSet<String>>,
    /// The names its config defines or undefines, and whether a line undefines one.
    defined: BTreeMap<String, bool>,
}

impl Tree {
    /// Reads `config`, what it includes and then `last`, which may not be there. `data_folder` is
    /// asked for PostgreSQL's when the config names none.
    pub(super) fn read(
        files: &dyn Files,
        syntax: Syntax,
        owners: &[String],
        config: &Path,
        last: Option<&Path>,
        flags: Option<BTreeSet<String>>,
        data_folder: impl FnOnce() -> Result<Option<PathBuf>, Unreadable>,
    ) -> Self {
        let files = Counted::new(files);
        let mut reader = Reader {
            files: &files,
            owners,
            root: dir_of(config).to_path_buf(),
            flags: flags.as_ref(),
            defines: BTreeMap::new(),
            undone: BTreeSet::new(),
            unsure: 0,
            idle: 0,
            unloaded: 0,
            loaded: 0,
            mod_ssl: ModSsl::Unknown,
            is_refused: false,
            depth: 0,
            folders: 0,
            chain: Vec::new(),
            count: 0,
            bytes: 0,
            faults: Vec::new(),
            idle_faults: Vec::new(),
        };
        let mut nodes = reader.file(syntax, config, Missing::IsFault);
        // With nothing read, nobody can say which data folder goes with it.
        let is_read = !nodes.is_empty() || reader.faults.is_empty();
        if syntax == Syntax::KeyValue && is_read {
            let named = nodes.iter().rfind(|node| node.name == "data_directory");
            let named = named.and_then(|node| node.args.first());
            let folder = match named {
                Some(named) if Path::new(named).has_root() => joined(&reader.root, named).map(Some),
                // It starts at the folder the server was started in, which nothing here tells.
                Some(_) => Err(Unreadable::Error),
                None => data_folder(),
            };
            match folder {
                Err(why) => {
                    reader.fault(why);
                    // No path starts there, so `joined` follows none.
                    reader.root = PathBuf::from("${data_directory}");
                }
                Ok(folder) => {
                    reader.root = folder.unwrap_or(reader.root);
                    let auto = reader.root.join("postgresql.auto.conf");
                    nodes.extend(reader.file(syntax, &auto, Missing::IsFine));
                    // Every data folder has a PG_VERSION. The one in use can hold settings, so not
                    // to have found it is a part not read.
                    if files.text(&auto, owners) == Err(Unreadable::NotFound)
                        && let Err(why) = files.text(&reader.root.join("PG_VERSION"), owners)
                    {
                        reader.fault(why);
                    }
                }
            }
        }
        if let Some(last) = last {
            nodes.extend(reader.file(syntax, last, Missing::IsFine));
        }
        if reader.is_refused {
            nodes.clear();
        }
        let undone = reader.undone;
        let defined = (reader.defines.into_keys())
            .map(|name| {
                let is_undone = undone.contains(&name);
                (name, is_undone)
            })
            .collect();
        Self {
            syntax,
            nodes,
            faults: reader.faults,
            idle_faults: reader.idle_faults,
            folder: reader.root,
            flags,
            defined,
        }
    }

    /// The settings outside every block named `each`.
    pub(super) fn top(&self, each: Option<&str>) -> Level {
        Rc::new(self.level(&self.nodes, each).0)
    }

    /// Each block named `each`, as the levels round it and its own, or the whole config as one
    /// level with no `each`. The words after a block's name are its own first setting, which stands
    /// as the block does.
    pub(super) fn blocks(&self, each: Option<&str>) -> Vec<Vec<Level>> {
        let Some(each) = each else {
            return vec![vec![self.top(None)]];
        };
        let mut out = Vec::new();
        self.walk(&self.nodes, each, &mut Vec::new(), &mut out);
        out
    }

    /// Every setting in whatever block it is, or those inside each block named `section`. One
    /// that Apache starts with a name against is left out.
    pub(super) fn every(&self, section: Option<&str>) -> Vec<Given> {
        let mut out = Vec::new();
        self.add_every(&self.nodes, section, &["ifdefine"], &mut out);
        out
    }

    /// Every setting but those that never count for TLS.
    pub(super) fn every_for_tls(&self) -> Vec<Given> {
        let mut out = Vec::new();
        self.add_every(&self.nodes, None, &["ifdefine", "ifmodule"], &mut out);
        out
    }

    /// Adds the settings of `nodes`, but those in one of Apache's blocks `tests` that never holds.
    fn add_every(
        &self,
        nodes: &[Node],
        section: Option<&str>,
        tests: &[&str],
        out: &mut Vec<Given>,
    ) {
        for node in nodes {
            if !node.block {
                if section.is_none() {
                    out.push(held(node));
                }
                continue;
            }
            let is_test = self.syntax == Syntax::Apache
                && (tests.iter()).any(|test| node.name.eq_ignore_ascii_case(test));
            if is_test && self.standing_of(node).is_none() {
                continue;
            }
            let round = section.filter(|name| !node.name.eq_ignore_ascii_case(name));
            self.add_every(&node.children, round, tests, out);
        }
    }

    fn walk(&self, nodes: &[Node], each: &str, round: &mut Vec<Level>, out: &mut Vec<Vec<Level>>) {
        let (level, inner) = self.level(nodes, Some(each));
        round.push(Rc::new(level));
        for (node, standing) in inner {
            if node.name.eq_ignore_ascii_case(each) {
                let mut levels = round.clone();
                let mut own = self.level(&node.children, Some(each)).0;
                if !node.args.is_empty() {
                    let words = held(node);
                    own.insert(0, Given { standing, ..words });
                }
                levels.push(Rc::new(own));
                out.push(levels);
            } else {
                self.walk(&node.children, each, round, out);
            }
        }
        round.pop();
    }

    /// The settings of `nodes`, and each block in them that is a level of its own, with how it
    /// stands.
    fn level<'a>(&self, nodes: &'a [Node], each: Option<&str>) -> Flat<'a> {
        let mut out = (Vec::new(), Vec::new());
        self.flatten(nodes, each, Standing::Holds, &mut out);
        out
    }

    /// Apache's blocks other than `each` only say when or where their settings apply, so those
    /// are settings of the level round them.
    fn flatten<'a>(
        &self,
        nodes: &'a [Node],
        each: Option<&str>,
        standing: Standing,
        out: &mut Flat<'a>,
    ) {
        for node in nodes {
            if !node.block {
                out.0.push(Given {
                    name: node.name.to_ascii_lowercase(),
                    words: node.args.clone(),
                    standing,
                });
                continue;
            }
            let is_each = each.is_some_and(|each| node.name.eq_ignore_ascii_case(each));
            if is_each || self.syntax != Syntax::Apache {
                out.1.push((node, standing));
            } else if let Some(own) = self.standing_of(node) {
                self.flatten(&node.children, each, standing.max(own), out);
            }
        }
    }

    /// How the settings in one of Apache's blocks count, or None when they never do.
    fn standing_of(&self, node: &Node) -> Option<Standing> {
        let test = node.args.first().map_or("", String::as_str);
        match node.name.to_ascii_lowercase().as_str() {
            "ifmodule" if is_mod_ssl(test) => Some(Standing::Holds),
            // TLS is off without the module, whatever its settings say.
            "ifmodule" if test.strip_prefix('!').is_some_and(is_mod_ssl) => None,
            "ifdefine" => self.if_defined(test),
            "ifmodule" | "ifversion" | "iffile" | "ifdirective" | "ifsection" => {
                Some(Standing::MayHold)
            }
            _ => Some(Standing::Beside),
        }
    }

    /// How an `IfDefine` counts. The config may define a name after the block that asks for it,
    /// and one can be given on Apache's command line, so a block for a name nobody has is kept.
    fn if_defined(&self, test: &str) -> Option<Standing> {
        let Some(flags) = &self.flags else {
            return Some(Standing::MayHold);
        };
        let name = test.strip_prefix('!').unwrap_or(test);
        let is_not = test.starts_with('!');
        match (flags.contains(name), self.defined.get(name)) {
            (true, Some(true)) | (false, Some(_)) => Some(Standing::MayHold),
            (true, _) => (!is_not).then_some(Standing::Holds),
            (false, None) if is_not => Some(Standing::Holds),
            (false, None) => Some(Standing::MayHold),
        }
    }
}

/// `line` with each `${NAME}` that `value` knows filled in. Apache leaves a bare `$NAME` alone.
fn fill_braced(line: &str, value: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some((before, after)) = rest.split_once("${")
        && let Some((name, tail)) = after.split_once('}')
    {
        out.push_str(before);
        out.push_str(&value(name).unwrap_or_else(|| format!("${{{name}}}")));
        rest = tail;
    }
    out.push_str(rest);
    out
}

const fn is_mod_ssl(test: &str) -> bool {
    test.eq_ignore_ascii_case("mod_ssl.c") || test.eq_ignore_ascii_case("ssl_module")
}

/// Settings, and the blocks beside them with how each stands.
type Flat<'a> = (Vec<Given>, Vec<(&'a Node, Standing)>);

fn held(node: &Node) -> Given {
    Given {
        name: node.name.to_ascii_lowercase(),
        words: node.args.clone(),
        standing: Standing::Holds,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Missing {
    IsFault,
    IsFine,
}

/// Whether a line of Apache's config has loaded `mod_ssl`, which may be built in as well.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModSsl {
    Unknown,
    /// No line has, and a block for it has a TLS setting that Apache skips if a later one does.
    Asked,
    Loaded,
}

struct Reader<'a> {
    files: &'a Counted<'a>,
    owners: &'a [String],
    /// Where a relative path starts, which is Apache's `ServerRoot` once that is set.
    root: PathBuf,
    /// The names Apache starts with defined, where the host says so.
    flags: Option<&'a BTreeSet<String>>,
    /// Apache's `Define` lines. One in a block that may not apply leaves the value not known.
    defines: BTreeMap<String, Option<String>>,
    /// The names Apache's `UnDefine` lines take away.
    undone: BTreeSet<String>,
    /// How many of Apache's blocks that may not apply are round the line being read.
    unsure: usize,
    /// How many of them never apply.
    idle: usize,
    /// How many of those are for an Apache without `mod_ssl`.
    unloaded: usize,
    /// How many blocks for an Apache with `mod_ssl` are round the line being read.
    loaded: usize,
    mod_ssl: ModSsl,
    /// PostgreSQL takes nothing from any file where one has a line it can't read.
    is_refused: bool,
    /// How many blocks of any kind are round it.
    depth: usize,
    /// How many folders are being read, each in the one before.
    folders: usize,
    /// The files being read, each included by the one before.
    chain: Vec<PathBuf>,
    count: usize,
    bytes: usize,
    faults: Vec<Unreadable>,
    idle_faults: Vec<Unreadable>,
}

impl Reader<'_> {
    fn fault(&mut self, why: Unreadable) {
        if self.never_holds() {
            return;
        }
        let faults = if self.idle > 0 {
            &mut self.idle_faults
        } else {
            &mut self.faults
        };
        if !faults.contains(&why) {
            faults.push(why);
        }
    }

    /// Notes `why` a part wasn't read, which leaves nothing of it. A parser's own words can quote
    /// a line of the file, so they go nowhere.
    fn nothing(&mut self, why: Unreadable) -> Vec<Node> {
        self.fault(why);
        Vec::new()
    }

    /// The statements of `path` and of what it includes.
    fn file(&mut self, syntax: Syntax, path: &Path, missing: Missing) -> Vec<Node> {
        if self.chain.iter().any(|open| open == path) {
            return self.nothing(Unreadable::Error);
        }
        self.count += 1;
        let is_full = self.bytes > MAX_TOTAL_BYTES;
        if self.chain.len() > MAX_DEPTH || self.count > MAX_FILES || is_full {
            return self.nothing(Unreadable::TooLarge);
        }
        let text = match self.files.text(path, self.owners) {
            Ok(text) => text,
            Err(Unreadable::NotFound) if missing == Missing::IsFine => return Vec::new(),
            Err(why) => return self.nothing(why),
        };
        self.bytes += text.len();
        if self.bytes > MAX_TOTAL_BYTES {
            return self.nothing(Unreadable::TooLarge);
        }
        self.chain.push(path.to_path_buf());
        let nodes = match syntax {
            Syntax::Nginx => match parse_whole_blocks(&text) {
                Ok(nodes) => self.nginx(nodes),
                Err(BadBlocks::TooDeep) => self.nothing(Unreadable::TooLarge),
                Err(BadBlocks::Syntax(_)) => self.nothing(Unreadable::Error),
            },
            Syntax::Apache => self.apache(&text),
            Syntax::KeyValue => self.key_value(&text, dir_of(path)),
        };
        self.chain.pop();
        nodes
    }

    /// Whether what is in one of Apache's blocks may not count at all.
    fn is_conditional(&self, node: &Node) -> bool {
        let test = node.args.first().map_or("", String::as_str);
        match node.name.to_ascii_lowercase().as_str() {
            "ifmodule" => !is_mod_ssl(test),
            "ifdefine" => {
                let has = |name| self.flags.is_some_and(|flags| flags.contains(name));
                !has(test) || self.undone.contains(test)
            }
            name => name.starts_with("if"),
        }
    }

    /// Whether a name Apache starts with keeps it from ever reading this place.
    const fn never_holds(&self) -> bool {
        self.idle > self.unloaded
    }

    /// Whether what is in one of Apache's blocks never counts, as it is for a build without
    /// `mod_ssl` or for a start name that isn't given.
    fn is_idle(&self, node: &Node) -> bool {
        let test = node.args.first().and_then(|test| test.strip_prefix('!'));
        test.is_some_and(|name| match node.name.to_ascii_lowercase().as_str() {
            "ifmodule" => is_mod_ssl(name),
            "ifdefine" => {
                self.flags.is_some_and(|flags| flags.contains(name)) && !self.undone.contains(name)
            }
            _ => false,
        })
    }

    /// Goes into one more block, or tells that they are nested too deep.
    const fn enter(&mut self) -> bool {
        self.depth += 1;
        self.depth <= MAX_BLOCK_DEPTH
    }

    /// The statements of each file `pattern` names.
    fn include(&mut self, syntax: Syntax, pattern: &Path, missing: Missing) -> Vec<Node> {
        match expand(self.files, pattern) {
            Ok(paths) => (paths.iter())
                .flat_map(|path| self.file(syntax, path, missing))
                .collect(),
            Err(why) => self.nothing(why),
        }
    }

    fn nginx(&mut self, nodes: Vec<Node>) -> Vec<Node> {
        let mut out = Vec::new();
        for mut node in nodes {
            if node.block {
                node.children = if self.enter() {
                    self.nginx(node.children)
                } else {
                    self.nothing(Unreadable::TooLarge)
                };
                self.depth -= 1;
                out.push(node);
            } else if node.name == "include" {
                for pattern in &node.args {
                    out.extend(match joined(&self.root, pattern) {
                        Ok(pattern) => self.include(Syntax::Nginx, &pattern, Missing::IsFault),
                        Err(why) => self.nothing(why),
                    });
                }
            } else {
                out.push(node);
            }
        }
        out
    }

    fn apache(&mut self, text: &str) -> Vec<Node> {
        let round = [
            self.unsure,
            self.idle,
            self.unloaded,
            self.loaded,
            self.depth,
        ];
        let out = self.apache_lines(text);
        [
            self.unsure,
            self.idle,
            self.unloaded,
            self.loaded,
            self.depth,
        ] = round;
        // Nothing is left of the whole file, wherever in it the reason is.
        out.unwrap_or_else(|why| self.nothing(why))
    }

    fn apache_lines(&mut self, text: &str) -> Result<Vec<Node>, Unreadable> {
        // The blocks that are open, the innermost last, each with what it adds to `unsure`, `idle`,
        // `unloaded` and `loaded`.
        let mut open: Vec<(Node, [usize; 4])> = Vec::new();
        let mut out = Vec::new();
        // How many `Macro` blocks are open. Apache stores the lines of one as text.
        let mut macros = 0_usize;
        let last = text.strip_suffix('\n').unwrap_or(text);
        if last.strip_suffix('\r').unwrap_or(last).ends_with('\\') {
            // The last line goes on in one that isn't there.
            self.fault(Unreadable::Error);
        }
        // Apache joins lines before it looks for a comment, so a comment can go on as well.
        let text = text.replace("\\\r\n", "").replace("\\\n", "");
        let lines = text.lines().map(str::trim);
        for line in lines.filter(|line| !line.is_empty() && !line.starts_with('#')) {
            let tag = line.strip_prefix('<').unwrap_or_default();
            let named = tag.split([' ', '\t', '>']).next().unwrap_or_default();
            if named.eq_ignore_ascii_case("macro") {
                macros += 1;
            } else if macros > 0 && named.eq_ignore_ascii_case("/macro") {
                macros -= 1;
                continue;
            }
            if macros > 0 {
                continue;
            }
            let mut done = if let Some(tag) = line.strip_prefix("</") {
                let name = tag.trim_end_matches('>').trim();
                let is_it = |one: &(Node, _)| one.0.name.eq_ignore_ascii_case(name);
                let (block, added) = open.pop().filter(is_it).ok_or(Unreadable::Error)?;
                let [unsure, idle, unloaded, loaded] = added;
                self.unsure -= unsure;
                self.idle -= idle;
                self.unloaded -= unloaded;
                self.loaded -= loaded;
                self.depth -= 1;
                vec![block]
            } else {
                let tag = line.strip_prefix('<');
                let node = self.directive(
                    tag.map_or(line, |tag| tag.strip_suffix('>').unwrap_or(tag)),
                    tag.is_some(),
                );
                if node.block {
                    if !self.enter() {
                        return Err(Unreadable::TooLarge);
                    }
                    let unsure = usize::from(self.is_conditional(&node));
                    let idle = usize::from(self.is_idle(&node));
                    let is_for_modules = node.name.eq_ignore_ascii_case("ifmodule");
                    let unloaded = idle * usize::from(is_for_modules);
                    let is_for_it = node.args.first().is_some_and(|test| is_mod_ssl(test));
                    let loaded = usize::from(is_for_modules && is_for_it);
                    self.unsure += unsure;
                    self.idle += idle;
                    self.unloaded += unloaded;
                    self.loaded += loaded;
                    open.push((node, [unsure, idle, unloaded, loaded]));
                    continue;
                }
                self.apache_statement(node)
            };
            let round = open.last_mut().map(|(block, ..)| &mut block.children);
            round.unwrap_or(&mut out).append(&mut done);
        }
        let is_closed = open.is_empty() && macros == 0;
        is_closed.then_some(out).ok_or(Unreadable::Error)
    }

    /// What one line says, its name a variable's too. The text its variables add counts with the
    /// text that was read, as each `Define` can be the one before twice over.
    fn directive(&mut self, line: &str, block: bool) -> Node {
        let bytes = Cell::new(self.bytes);
        let value = |name: &str| {
            let value = self.defines.get(name)?.as_ref()?;
            bytes.update(|bytes| bytes.saturating_add(value.len()));
            (bytes.get() <= MAX_TOTAL_BYTES).then(|| value.clone())
        };
        let filled = fill_braced(line, value);
        self.bytes = bytes.get();
        if self.bytes > MAX_TOTAL_BYTES {
            self.fault(Unreadable::TooLarge);
        }
        let filled = filled.trim();
        let (name, rest) = (filled.split_once(char::is_whitespace)).unwrap_or((filled, ""));
        if name.contains("${") || name.starts_with(['"', '\'']) {
            // It could be any setting.
            self.fault(Unreadable::Error);
        }
        Node {
            name: name.to_owned(),
            args: words(rest),
            children: Vec::new(),
            block,
        }
    }

    /// What a statement comes to: itself, or what it includes.
    fn apache_statement(&mut self, node: Node) -> Vec<Node> {
        let Some(first) = node.args.first() else {
            return vec![node];
        };
        let name = node.name.to_ascii_lowercase();
        // Stock configs have `SSLRandomSeed` in such a block before the module's line.
        let is_tls = name.starts_with("ssl") && name != "sslrandomseed";
        let others = [
            "define",
            "include",
            "includeoptional",
            "serverroot",
            "undefine",
        ];
        let counts = is_tls || others.contains(&name.as_str());
        if counts && self.loaded > 0 && self.idle == 0 && self.mod_ssl == ModSsl::Unknown {
            self.mod_ssl = ModSsl::Asked;
        }
        let has_no_module = self.unloaded > 0 && self.idle == self.unloaded;
        match name.as_str() {
            "include" | "includeoptional" if self.never_holds() => {}
            "include" => return self.apache_include(first, Missing::IsFault),
            "includeoptional" => return self.apache_include(first, Missing::IsFine),
            // A block for an Apache without the module applies until a line in it loads that.
            "loadmodule" if has_no_module && is_mod_ssl(first) => {
                self.faults.push(Unreadable::Error);
            }
            // One without it reads these, and a site's own check can ask about such a host.
            "define" | "undefine" | "serverroot" if has_no_module => self.fault(Unreadable::Error),
            // A macro's text can hold any setting, block or include.
            "use" => self.fault(Unreadable::Error),
            _ if self.idle > 0 => {}
            "loadmodule" if is_mod_ssl(first) => {
                if self.mod_ssl == ModSsl::Asked {
                    self.fault(Unreadable::Error);
                }
                self.mod_ssl = ModSsl::Loaded;
            }
            "serverroot" => {
                if self.unsure > 0 && self.root != Path::new(first) {
                    self.fault(Unreadable::Error);
                }
                self.root = PathBuf::from(first);
            }
            "define" => {
                let value = Some(node.args.get(1).cloned().unwrap_or_default());
                let is_sure = self.unsure == 0 || self.defines.get(first) == Some(&value);
                self.defines
                    .insert(first.clone(), value.filter(|_| is_sure));
            }
            "undefine" => {
                self.defines.insert(first.clone(), None);
                self.undone.insert(first.clone());
            }
            _ => {}
        }
        vec![node]
    }

    fn apache_include(&mut self, what: &str, missing: Missing) -> Vec<Node> {
        if what.contains("${") {
            return self.nothing(Unreadable::Error);
        }
        let paths = joined(&self.root, what).and_then(|pattern| expand(self.files, &pattern));
        match paths {
            Ok(paths) => (paths.iter())
                .flat_map(|path| self.apache_path(path, missing))
                .collect(),
            Err(why) => self.nothing(why),
        }
    }

    /// The statements of the file at `path`, or of every file in that folder and in those inside
    /// it. Apache takes one whose name starts with a dot there.
    fn apache_path(&mut self, path: &Path, missing: Missing) -> Vec<Node> {
        let names = match self.files.list(path) {
            Ok(Some(names)) => names,
            Ok(None) | Err(Unreadable::NotFound) => {
                return self.file(Syntax::Apache, path, missing);
            }
            Err(why) => return self.nothing(why),
        };
        if self.folders == MAX_DEPTH {
            return self.nothing(Unreadable::TooLarge);
        }
        self.folders += 1;
        let nodes = (names.iter())
            .flat_map(|name| self.apache_path(&path.join(name), missing))
            .collect();
        self.folders -= 1;
        nodes
    }

    fn key_value(&mut self, text: &str, folder: &Path) -> Vec<Node> {
        let mut out = Vec::new();
        for line in text.lines() {
            let (name, value) = match setting(line) {
                Ok(Some(setting)) => setting,
                Ok(None) => continue,
                Err(why) => {
                    self.is_refused = true;
                    return self.nothing(why);
                }
            };
            let path = joined(folder, &value);
            let path = path.and_then(|path| {
                let is_named = !value.trim().is_empty();
                is_named.then_some(path).ok_or(Unreadable::Error)
            });
            let nodes = match (name.as_str(), path) {
                ("include", Ok(path)) => self.file(Syntax::KeyValue, &path, Missing::IsFault),
                ("include_if_exists", Ok(path)) => {
                    self.file(Syntax::KeyValue, &path, Missing::IsFine)
                }
                ("include_dir", Ok(path)) => self.key_value_folder(&path),
                ("include" | "include_if_exists" | "include_dir", Err(why)) => self.nothing(why),
                _ => vec![Node {
                    name,
                    args: vec![value],
                    children: Vec::new(),
                    block: false,
                }],
            };
            out.extend(nodes);
        }
        out
    }

    fn key_value_folder(&mut self, folder: &Path) -> Vec<Node> {
        let names = match self.files.list(folder) {
            Ok(Some(names)) => names,
            Ok(None) => return self.nothing(Unreadable::Error),
            Err(why) => return self.nothing(why),
        };
        let is_conf = |name: &&String| {
            let extension = Path::new(name.as_str()).extension();
            !name.starts_with('.') && extension.is_some_and(|extension| extension == "conf")
        };
        let mut out = Vec::new();
        for path in (names.iter().filter(is_conf)).map(|name| folder.join(name)) {
            // PostgreSQL passes over a folder whatever it's called and however much is in it.
            let is_folder = match self.files.list(&path) {
                Ok(names) => names.is_some(),
                Err(why) => why == Unreadable::TooLarge && !self.files.is_spent(),
            };
            if !is_folder {
                out.extend(self.file(Syntax::KeyValue, &path, Missing::IsFault));
            }
        }
        out
    }
}

/// `path` from `base`. One with a `..` isn't followed, as what it names depends on the links
/// before it, nor is one from a folder that isn't known.
///
/// # Errors
///
/// [`Unreadable::Error`] for such a path.
pub(super) fn joined(base: &Path, path: &str) -> Result<PathBuf, Unreadable> {
    let whole = base.join(path);
    let has_parent = whole.components().any(|part| part == Component::ParentDir);
    let is_from_unknown = !path.starts_with('/') && base.to_string_lossy().contains("${");
    if has_parent || is_from_unknown || !whole.has_root() {
        return Err(Unreadable::Error);
    }
    Ok(resolve(base, path))
}

/// The name in lower case and the value of a line of PostgreSQL's config, or None for a line with
/// neither. The `=` may be left out, and a quote in a quoted value is doubled or has a backslash.
///
/// # Errors
///
/// [`Unreadable::Error`] for a line PostgreSQL doesn't take, or a character given by its code.
fn setting(line: &str) -> Result<Option<(String, String)>, Unreadable> {
    let is_end = |rest: &str| {
        let rest = rest.trim_start();
        rest.is_empty() || rest.starts_with('#')
    };
    if is_end(line) {
        return Ok(None);
    }
    let line = line.trim_start();
    let in_name = |c: char| is_letter(c) || c.is_ascii_digit() || c == '.';
    let (name, rest) = line.split_at(line.find(|c| !in_name(c)).unwrap_or(line.len()));
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
    let (value, rest) = if let Some(quoted) = rest.strip_prefix('\'') {
        unquoted(quoted).ok_or(Unreadable::Error)?
    } else {
        let end = rest.find(|c: char| c == '#' || c.is_whitespace());
        let (value, rest) = rest.split_at(end.unwrap_or(rest.len()));
        (
            value.to_owned(),
            is_bare(value).then_some(rest).ok_or(Unreadable::Error)?,
        )
    };
    let is_named = is_id(name) || is_qualified(name);
    let is_whole = is_named && is_end(rest);
    let setting = is_whole.then(|| (name.to_ascii_lowercase(), value));
    setting.map(Some).ok_or(Unreadable::Error)
}

/// The value whose opening quote is before `text`, and what follows its closing one.
fn unquoted(text: &str) -> Option<(String, &str)> {
    let mut value = String::new();
    let mut chars = text.chars();
    loop {
        match chars.next()? {
            '\'' if !chars.as_str().starts_with('\'') => return Some((value, chars.as_str())),
            '\'' => value.extend(chars.next()),
            '\\' => {
                let c = chars.next()?;
                value.push(match c {
                    'b' => '\u{8}',
                    'f' => '\u{c}',
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    '0'..='7' => return None,
                    c => c,
                });
            }
            c => value.push(c),
        }
    }
}

const fn is_letter(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || !c.is_ascii()
}

/// Whether `text` is a name with no dot in it, by `guc-file.l`.
fn is_id(text: &str) -> bool {
    let in_id = |c: char| is_letter(c) || c.is_ascii_digit();
    text.starts_with(is_letter) && text.chars().all(in_id)
}

/// Whether `text` is an extension's setting, such as `auto_explain.log_timing`.
fn is_qualified(text: &str) -> bool {
    (text.split_once('.')).is_some_and(|(own, name)| is_id(own) && is_id(name))
}

/// Whether PostgreSQL takes `value` with no quotes round it: a word that starts with a letter, or
/// a number, a whole one with or without a unit. An exponent needs a point. `server.crt` reads as an extension's setting,
/// which no value can be.
fn is_bare(value: &str) -> bool {
    if is_qualified(value) {
        return false;
    }
    if value.starts_with(is_letter) {
        let in_word = |c: char| is_letter(c) || c.is_ascii_digit() || "-._:/".contains(c);
        return value.chars().all(in_word);
    }
    let number = value.strip_prefix(['-', '+']).unwrap_or(value);
    if !number.starts_with(|c: char| c.is_ascii_digit() || c == '.') {
        return false;
    }
    let is_unit = |text: &str| text.chars().all(|c| c.is_ascii_alphabetic());
    let hex = number.strip_prefix("0x");
    hex.is_some_and(|hex| is_unit(hex.trim_start_matches(|c: char| c.is_ascii_hexdigit())))
        || is_unit(number.trim_start_matches(|c: char| c.is_ascii_digit()))
        || number.contains('.') && number.parse::<f64>().is_ok()
}

/// The paths `pattern` names, sorted. One with no wildcard is itself, there or not.
///
/// # Errors
///
/// A folder that is there and can't be listed, more matches than the cap, or a pattern with an
/// escape in it.
pub(super) fn expand(files: &dyn Files, pattern: &Path) -> Result<Vec<PathBuf>, Unreadable> {
    let mut found = vec![PathBuf::new()];
    let mut is_wild = false;
    let options = glob::MatchOptions {
        case_sensitive: !cfg!(windows),
        ..SEGMENT
    };
    // The matcher knows no escape and would take `\[` for the start of a set.
    let has = |is: fn(&str) -> bool| {
        (pattern.components()).any(|part| is(&part.as_os_str().to_string_lossy()))
    };
    let is_escaped = |part: &str| part != "\\" && part.contains('\\');
    // It has no named class such as `[[:digit:]]` either.
    let is_class = |part: &str| ["[:", "[.", "[="].iter().any(|start| part.contains(start));
    if has(has_wildcard) && (has(is_escaped) || has(is_class)) {
        return Err(Unreadable::Error);
    }
    for part in pattern.components() {
        let Component::Normal(segment) = part else {
            for path in &mut found {
                path.push(part);
            }
            continue;
        };
        let segment = segment.to_string_lossy();
        if !is_wild && !has_wildcard(&segment) {
            for path in &mut found {
                path.push(segment.as_ref());
            }
            continue;
        }
        // Past the first wildcard a plain name has to be there too.
        is_wild = true;
        // glob(3) and Apache take `[^` for `[!`.
        let segment = segment.replace("[^", "[!");
        let wanted = glob::Pattern::new(&segment).map_err(|_| Unreadable::Error)?;
        let mut next = Vec::new();
        for dir in &found {
            match files.list(dir) {
                Ok(Some(names)) => {
                    let names = names
                        .iter()
                        .filter(|name| wanted.matches_with(name, options));
                    next.extend(names.map(|name| dir.join(name)));
                }
                // A plain file can sit beside the folders a wildcard names.
                Ok(None) | Err(Unreadable::NotFound) => {}
                Err(why) => return Err(why),
            }
        }
        if next.len() > MAX_MATCHES {
            return Err(Unreadable::TooLarge);
        }
        found = next;
    }
    found.sort();
    Ok(found)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// One folder of `names`, none ending in `.conf`, and a config that lists it `times` over.
    struct Folder {
        names: usize,
        line: String,
        times: usize,
        listed: Cell<usize>,
        read: Cell<usize>,
    }

    impl Folder {
        /// A config that says `text`, beside an empty folder.
        fn saying(text: String) -> Self {
            Self {
                names: 0,
                line: text,
                times: 1,
                listed: Cell::new(0),
                read: Cell::new(0),
            }
        }
    }

    impl Files for Folder {
        fn text(&self, path: &Path, _: &[String]) -> Result<String, Unreadable> {
            self.read.update(|read| read + 1);
            if path.ends_with("main") {
                Ok(self.line.repeat(self.times))
            } else {
                Err(Unreadable::NotFound)
            }
        }

        fn certificate(&self, _: &Path) -> Result<Vec<u8>, Unreadable> {
            Err(Unreadable::NotFound)
        }

        fn list(&self, dir: &Path) -> Result<Option<Vec<String>>, Unreadable> {
            if !dir.ends_with("many") {
                return Ok(None);
            }
            self.listed.update(|listed| listed + 1);
            Ok(Some((0..self.names).map(|n| format!("n{n}")).collect()))
        }
    }

    #[test]
    fn a_bare_value_is_a_word_or_one_whole_number() {
        for good in [
            "on", "TLSv1", "-1", "128MB", "0x1f", "0xFFkB", "1.1", ".5", "1.5e-3",
        ] {
            assert!(is_bare(good), "{good}");
        }
        for bad in [
            "", "a.b", "1e0", "1MB2", "0x1g2", "1.5MB", "1-2", "/tmp", "50%",
        ] {
            assert!(!is_bare(bad), "{bad}");
        }
    }

    #[test]
    fn an_ifdefine_block_is_settled_by_the_names_apache_starts_with() {
        let (holds, may, never) = (Some(Standing::Holds), Some(Standing::MayHold), None);
        // (the test, with `SSL` a start name and `LATE` the config's own, with no start names known)
        let cases = [
            ("SSL", holds, may),
            ("!SSL", never, may),
            ("OTHER", may, may),
            ("!OTHER", holds, may),
            ("LATE", may, may),
            ("!LATE", may, may),
        ];
        for (test, known, unknown) in cases {
            let text = format!("Define LATE\n<IfDefine {test}>\nSSLProtocol all\n</IfDefine>\n");
            let files = Folder::saying(text);
            for (flags, wanted) in [
                (Some(BTreeSet::from(["SSL".to_owned()])), known),
                (None, unknown),
            ] {
                let tree = Tree::read(
                    &files,
                    Syntax::Apache,
                    &[],
                    Path::new("/etc/main"),
                    None,
                    flags,
                    || Ok(None),
                );
                let level = tree.top(None);
                let given = level.iter().find(|given| given.name == "sslprotocol");
                assert_eq!(given.map(|given| given.standing), wanted, "{test}");
            }
        }
    }

    #[test]
    fn a_define_that_may_not_apply_leaves_no_value_and_an_undefined_flag_may_hold() {
        let protocols = |text: &str| {
            let files = Folder::saying(text.to_owned());
            let flags = Some(BTreeSet::from(["SSL".to_owned()]));
            let config = Path::new("/etc/main");
            let tree = Tree::read(&files, Syntax::Apache, &[], config, None, flags, || {
                Ok(None)
            });
            let level = tree.top(None);
            let told: Vec<_> = (level.iter())
                .filter(|given| given.name == "sslprotocol")
                .map(|given| (given.words.join(" "), given.standing))
                .collect();
            (told, tree.faults)
        };
        let (holds, may) = (Standing::Holds, Standing::MayHold);
        for (text, words, standing) in [
            ("<IfDefine X>\nDefine P b\n</IfDefine>\n", "${P}", holds),
            ("<IfDefine X>\nDefine P a\n</IfDefine>\n", "a", holds),
            (
                "<IfModule mod_ssl.c>\nDefine P b\n</IfModule>\n",
                "b",
                holds,
            ),
            ("<If \"x\">\n</If>\nDefine P b\n", "b", holds),
            ("UnDefine P\n", "${P}", holds),
            // Only the braces make it a variable.
            ("Define P $Q\nDefine Q b\n", "$Q", holds),
            ("UnDefine SSL\n", "a", may),
        ] {
            let line = "SSLProtocol ${P}\n";
            let line = if standing == may {
                format!("<IfDefine SSL>\n{line}</IfDefine>\n")
            } else {
                line.to_owned()
            };
            let (told, faults) = protocols(&format!("Define P a\n{text}{line}"));
            assert_eq!(told, [(words.to_owned(), standing)], "{text}");
            assert_eq!(faults, [], "{text}");
        }
        let moved = "ServerRoot /a\n<IfDefine X>\nServerRoot /b\n</IfDefine>\n";
        assert_eq!(protocols(moved).1, [Unreadable::Error]);
        // A block that never applies and never ends takes the whole file with it.
        let open = "SSLProtocol all\n<IfModule !mod_ssl.c>\n";
        assert_eq!(protocols(open), (Vec::new(), vec![Unreadable::Error]));
    }

    #[test]
    fn a_line_that_goes_on_past_the_end_is_a_fault_beside_what_it_says() {
        let read = |text: &str| {
            let files = Folder::saying(text.to_owned());
            let config = Path::new("/etc/main");
            let tree = Tree::read(&files, Syntax::Apache, &[], config, None, None, || Ok(None));
            let level = tree.top(None);
            (level.first().unwrap().words.concat(), tree.faults)
        };
        for end in ["\\", "\\\n", "\\\r\n"] {
            let told = read(&format!("SSLProtocol TLSv1.3{end}"));
            assert_eq!(told, ("TLSv1.3".to_owned(), vec![Unreadable::Error]));
        }
        let told = read("SSLProtocol \\\r\nTLSv1.3\r\n");
        assert_eq!(told, ("TLSv1.3".to_owned(), Vec::new()));
    }

    #[test]
    fn what_an_apache_without_mod_ssl_would_set_is_a_fault_for_a_sites_check_alone() {
        for line in ["Define P b", "UnDefine P", "ServerRoot /b"] {
            for (block, wanted) in [
                ("IfModule !mod_ssl.c", &[Unreadable::Error][..]),
                ("IfDefine !SSL", &[]),
            ] {
                let name = block.split(' ').next().unwrap();
                let files = Folder::saying(format!("<{block}>\n{line}\n</{name}>\n"));
                let flags = Some(BTreeSet::from(["SSL".to_owned()]));
                let config = Path::new("/etc/main");
                let tree = Tree::read(&files, Syntax::Apache, &[], config, None, flags, || {
                    Ok(None)
                });
                assert_eq!(tree.idle_faults, wanted, "{line} in {block}");
                assert_eq!(tree.faults, [], "{line} in {block}");
            }
        }
    }

    #[test]
    fn a_folder_listed_over_and_over_ends_the_read() {
        let cases = [
            (Syntax::KeyValue, "include_dir '/many'\n"),
            (Syntax::Nginx, "include /many/*.conf;\n"),
            (Syntax::Apache, "IncludeOptional /many\n"),
        ];
        for (syntax, line) in cases {
            for (names, times, most) in [(5_000, 1_000, MAX_LISTED / 5_000), (0, 3, 3)] {
                let files = Folder {
                    names,
                    line: line.to_owned(),
                    times,
                    listed: Cell::new(0),
                    read: Cell::new(0),
                };
                let config = Path::new("/etc/main");
                let tree = Tree::read(&files, syntax, &[], config, None, None, || Ok(None));
                let is_cut = tree.faults.contains(&Unreadable::TooLarge);
                assert_eq!(is_cut, names > 0, "{syntax:?}, {names} names");
                assert!(files.listed.get() <= most, "{syntax:?}: {:?}", files.listed);
            }
        }
    }

    #[test]
    fn a_listing_past_what_is_left_is_not_given() {
        let mut files = Folder::saying(String::new());
        files.names = MAX_LISTED / 2;
        let files = Counted::new(&files);
        let many = Path::new("/many");
        assert_eq!(files.list(many).unwrap().unwrap().len(), MAX_LISTED / 2);
        assert_eq!(files.list(many), Err(Unreadable::TooLarge));
        assert_eq!(files.list(Path::new("/file")), Err(Unreadable::TooLarge));
    }

    #[test]
    fn blocks_in_blocks_and_variables_in_variables_end_the_read() {
        let nested =
            |open: &str, close: &str, deep: usize| [open.repeat(deep), close.repeat(deep)].concat();
        let doubled = |lines: usize| {
            let more = (1..=lines).map(|n| format!("Define V{n} ${{V{0}}}${{V{0}}}\n", n - 1));
            format!("Define V0 0123456789\n{}", more.collect::<String>())
        };
        let location = |deep| nested("<Location />\n", "</Location>\n", deep);
        let too_large = &[Unreadable::TooLarge][..];
        for (syntax, text, wanted) in [
            (Syntax::Nginx, nested("a {", "}", MAX_BLOCK_DEPTH), &[][..]),
            (
                Syntax::Nginx,
                nested("a {", "}", MAX_BLOCK_DEPTH + 1),
                too_large,
            ),
            (Syntax::Apache, location(MAX_BLOCK_DEPTH), &[]),
            (Syntax::Apache, location(MAX_BLOCK_DEPTH + 1), too_large),
            (Syntax::Apache, doubled(10), &[]),
            (Syntax::Apache, doubled(60), too_large),
        ] {
            let start = text.get(..60).unwrap().to_owned();
            let files = Folder::saying(text);
            let config = Path::new("/etc/main");
            let tree = Tree::read(&files, syntax, &[], config, None, None, || Ok(None));
            assert_eq!(tree.faults, wanted, "{syntax:?} {start}");
        }
    }

    #[test]
    fn a_copy_of_the_files_reads_each_once_and_nothing_past_its_time() {
        let files = Folder::saying("a".to_owned());
        let (many, main) = (Path::new("/many"), Path::new("/etc/main"));
        let late = Snapshot::new(&files, Instant::now());
        assert_eq!(late.text(main, &[]), Err(Unreadable::Timeout));
        assert_eq!(late.certificate(main), Err(Unreadable::Timeout));
        assert_eq!(late.list(many), Err(Unreadable::Timeout));
        assert_eq!(files.listed.get(), 0);

        let snapshot = Snapshot::new(&files, Instant::now() + Duration::from_mins(1));
        assert_eq!(snapshot.text(main, &[]).as_deref(), Ok("a"));
        assert_eq!(snapshot.text(main, &[]).as_deref(), Ok("a"));
        assert_eq!(files.read.get(), 1);
        assert_eq!(snapshot.list(many), Ok(Some(Vec::new())));
    }
}
