// Project:   hyperi-agent
// File:      crates/agent-core/src/checks/conf_tree.rs
// Purpose:   A service's config as a tree of settings, with its includes in place
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A service's config as a tree of settings, with its includes in place.
//!
//! A snippet that two servers include counts in both, so a file is read each time it is named.
//! The caps are the catalogue's.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use serde::Deserialize;

use super::facts::Unreadable;
use crate::catalogue::conf::{
    MAX_DEPTH, MAX_FILES, MAX_MATCHES, MAX_TOTAL_BYTES, Node, SEGMENT, Unset, dir_of, has_wildcard,
    logical_lines, parse_blocks, resolve, substitute, words,
};
use crate::catalogue::{read_for_check, read_public, reason};

/// What the reader opens on a host.
pub trait Files {
    /// A config file of at most 4 MiB, which root or one of `owners` alone can change.
    ///
    /// # Errors
    ///
    /// Why it was not read.
    fn text(&self, path: &Path, owners: &[String]) -> Result<String, Unreadable>;

    /// A certificate file, whoever owns it.
    ///
    /// # Errors
    ///
    /// Why it was not read.
    fn certificate(&self, path: &Path) -> Result<Vec<u8>, Unreadable>;

    /// The names in a folder, sorted.
    ///
    /// # Errors
    ///
    /// Why it was not listed.
    fn list(&self, dir: &Path) -> Result<Vec<String>, Unreadable>;
}

/// Most names one folder may hold to be listed.
const MAX_NAMES: usize = 10_000;

/// Most names one config's includes may list in all. Each listing costs one more, so a folder
/// named over and over runs out too.
const MAX_LISTED: usize = 100_000;

/// The files of a host, with [`MAX_LISTED`] names to list between them.
struct Counted<'a> {
    files: &'a dyn Files,
    left: Cell<usize>,
}

impl<'a> Counted<'a> {
    const fn new(files: &'a dyn Files) -> Self {
        Self {
            files,
            left: Cell::new(MAX_LISTED),
        }
    }
}

impl Files for Counted<'_> {
    fn text(&self, path: &Path, owners: &[String]) -> Result<String, Unreadable> {
        self.files.text(path, owners)
    }

    fn certificate(&self, path: &Path) -> Result<Vec<u8>, Unreadable> {
        self.files.certificate(path)
    }

    fn list(&self, dir: &Path) -> Result<Vec<String>, Unreadable> {
        if self.left.get() == 0 {
            return Err(Unreadable::TooLarge);
        }
        let names = self.files.list(dir);
        let cost = 1 + names.as_ref().map_or(0, Vec::len);
        self.left.set(self.left.get().saturating_sub(cost));
        names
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

    fn list(&self, dir: &Path) -> Result<Vec<String>, Unreadable> {
        let entries = std::fs::read_dir(dir).map_err(|e| reason(&e))?;
        let name = |entry: std::io::Result<std::fs::DirEntry>| {
            let entry = entry.map_err(|e| reason(&e))?;
            Ok(entry.file_name().to_string_lossy().into_owned())
        };
        let entries = entries.take(MAX_NAMES + 1);
        let mut names = entries.map(name).collect::<Result<Vec<_>, _>>()?;
        if names.len() > MAX_NAMES {
            return Err(Unreadable::TooLarge);
        }
        names.sort();
        Ok(names)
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
            chain: Vec::new(),
            count: 0,
            bytes: 0,
            faults: Vec::new(),
        };
        let mut nodes = reader.file(syntax, config, Missing::IsFault);
        if syntax == Syntax::KeyValue {
            let named = nodes.iter().rfind(|node| node.name == "data_directory");
            let named = named.and_then(|node| node.args.first()).map(PathBuf::from);
            let folder = named.map_or_else(data_folder, |named| Ok(Some(named)));
            match folder {
                Ok(Some(folder)) => reader.root = folder,
                Ok(None) => {}
                Err(why) => reader.fault(why),
            }
            let auto = reader.root.join("postgresql.auto.conf");
            nodes.extend(reader.file(syntax, &auto, Missing::IsFine));
        }
        if let Some(last) = last {
            nodes.extend(reader.file(syntax, last, Missing::IsFine));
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
    /// level with no `each`. The words after a block's name are its own first setting.
    pub(super) fn blocks(&self, each: Option<&str>) -> Vec<Vec<Level>> {
        let Some(each) = each else {
            return vec![vec![self.top(None)]];
        };
        let mut out = Vec::new();
        self.walk(&self.nodes, each, &mut Vec::new(), &mut out);
        out
    }

    /// Every setting in whatever block it is, or those inside each block named `section`.
    pub(super) fn every(&self, section: Option<&str>) -> Vec<Given> {
        fn add(nodes: &[Node], section: Option<&str>, out: &mut Vec<Given>) {
            for node in nodes {
                if node.block {
                    let round = section.filter(|name| !node.name.eq_ignore_ascii_case(name));
                    add(&node.children, round, out);
                } else if section.is_none() {
                    out.push(held(node));
                }
            }
        }
        let mut out = Vec::new();
        add(&self.nodes, section, &mut out);
        out
    }

    fn walk(&self, nodes: &[Node], each: &str, round: &mut Vec<Level>, out: &mut Vec<Vec<Level>>) {
        let (level, inner) = self.level(nodes, Some(each));
        round.push(Rc::new(level));
        for node in inner {
            if node.name.eq_ignore_ascii_case(each) {
                let mut levels = round.clone();
                let mut own = self.level(&node.children, Some(each)).0;
                if !node.args.is_empty() {
                    own.insert(0, held(node));
                }
                levels.push(Rc::new(own));
                out.push(levels);
            } else {
                self.walk(&node.children, each, round, out);
            }
        }
        round.pop();
    }

    /// The settings of `nodes`, and each block in them that is a level of its own.
    fn level<'a>(&self, nodes: &'a [Node], each: Option<&str>) -> (Vec<Given>, Vec<&'a Node>) {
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
        out: &mut (Vec<Given>, Vec<&'a Node>),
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
                out.1.push(node);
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

const fn is_mod_ssl(test: &str) -> bool {
    test.eq_ignore_ascii_case("mod_ssl.c") || test.eq_ignore_ascii_case("ssl_module")
}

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

struct Reader<'a> {
    files: &'a dyn Files,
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
    /// The files being read, each included by the one before.
    chain: Vec<PathBuf>,
    count: usize,
    bytes: usize,
    faults: Vec<Unreadable>,
}

impl Reader<'_> {
    fn fault(&mut self, why: Unreadable) {
        if !self.faults.contains(&why) {
            self.faults.push(why);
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
            Syntax::Nginx => match parse_blocks(&text, false) {
                Ok(nodes) => self.nginx(nodes),
                Err(_) => self.nothing(Unreadable::Error),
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
                node.children = self.nginx(node.children);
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
        let unsure = self.unsure;
        let out = self.apache_lines(text);
        self.unsure = unsure;
        out
    }

    fn apache_lines(&mut self, text: &str) -> Vec<Node> {
        // The blocks that are open, the innermost last.
        let mut open: Vec<Node> = Vec::new();
        let mut unsure = Vec::new();
        let mut out = Vec::new();
        for line in logical_lines(text, "#") {
            let mut done = if let Some(tag) = line.strip_prefix("</") {
                let name = tag.trim_end_matches('>').trim();
                let Some(block) = open.pop().filter(|b| b.name.eq_ignore_ascii_case(name)) else {
                    return self.nothing(Unreadable::Error);
                };
                self.unsure -= unsure.pop().unwrap_or_default();
                vec![block]
            } else {
                let tag = line.strip_prefix('<');
                let node = self.directive(
                    tag.map_or(&line, |tag| tag.strip_suffix('>').unwrap_or(tag)),
                    tag.is_some(),
                );
                if node.block {
                    unsure.push(usize::from(self.is_conditional(&node)));
                    self.unsure += unsure.last().copied().unwrap_or_default();
                    open.push(node);
                    continue;
                }
                self.apache_statement(node)
            };
            let round = open.last_mut().map(|block| &mut block.children);
            round.unwrap_or(&mut out).append(&mut done);
        }
        if !open.is_empty() {
            return self.nothing(Unreadable::Error);
        }
        out
    }

    fn directive(&self, line: &str, block: bool) -> Node {
        let (name, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        let filled = substitute(
            rest,
            &|name| self.defines.get(name).cloned().flatten(),
            Unset::Keep,
        );
        Node {
            name: name.to_owned(),
            args: words(&filled.unwrap_or_default()),
            children: Vec::new(),
            block,
        }
    }

    /// What a statement comes to: itself, or what it includes.
    fn apache_statement(&mut self, node: Node) -> Vec<Node> {
        let Some(first) = node.args.first() else {
            return vec![node];
        };
        match node.name.to_ascii_lowercase().as_str() {
            "include" => return self.apache_include(first, Missing::IsFault),
            "includeoptional" => return self.apache_include(first, Missing::IsFine),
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

    /// A folder includes every file in it.
    fn apache_include(&mut self, what: &str, missing: Missing) -> Vec<Node> {
        if what.contains("${") {
            return self.nothing(Unreadable::Error);
        }
        let mut pattern = match joined(&self.root, what) {
            Ok(pattern) => pattern,
            Err(why) => return self.nothing(why),
        };
        match self.files.list(&pattern) {
            Ok(_) => pattern.push("*"),
            Err(Unreadable::TooLarge) => return self.nothing(Unreadable::TooLarge),
            Err(_) => {}
        }
        self.include(Syntax::Apache, &pattern, missing)
    }

    fn key_value(&mut self, text: &str, folder: &Path) -> Vec<Node> {
        let mut out = Vec::new();
        for (name, value) in text.lines().filter_map(setting) {
            let is_include = matches!(
                name.as_str(),
                "include" | "include_if_exists" | "include_dir"
            );
            let path = match joined(folder, &value) {
                Err(why) if is_include => {
                    self.fault(why);
                    continue;
                }
                path => path.unwrap_or_default(),
            };
            match name.as_str() {
                "include" => out.extend(self.file(Syntax::KeyValue, &path, Missing::IsFault)),
                "include_if_exists" => {
                    out.extend(self.file(Syntax::KeyValue, &path, Missing::IsFine));
                }
                "include_dir" => out.extend(self.key_value_folder(&path)),
                _ => out.push(Node {
                    name,
                    args: vec![value],
                    children: Vec::new(),
                    block: false,
                }),
            }
        }
        out
    }

    fn key_value_folder(&mut self, folder: &Path) -> Vec<Node> {
        let names = match self.files.list(folder) {
            Ok(names) => names,
            Err(why) => return self.nothing(why),
        };
        let is_conf = |name: &&String| {
            let extension = Path::new(name.as_str()).extension();
            !name.starts_with('.') && extension.is_some_and(|extension| extension == "conf")
        };
        (names.iter().filter(is_conf))
            .flat_map(|name| self.file(Syntax::KeyValue, &folder.join(name), Missing::IsFault))
            .collect()
    }
}

/// `path` from `base`. One with a `..` isn't followed, as what it names depends on the links
/// before it.
///
/// # Errors
///
/// [`Unreadable::Error`] for such a path.
pub(super) fn joined(base: &Path, path: &str) -> Result<PathBuf, Unreadable> {
    let has_parent = |path: &Path| path.components().any(|part| part == Component::ParentDir);
    if has_parent(&base.join(path)) {
        return Err(Unreadable::Error);
    }
    Ok(resolve(base, path))
}

/// The name in lower case and the value of a line of PostgreSQL's config. The `=` may be left
/// out, and a quote in a quoted value is doubled or has a backslash.
fn setting(line: &str) -> Option<(String, String)> {
    let line = line.trim_start();
    let end = line.find(|c: char| c == '=' || c == '#' || c.is_whitespace())?;
    let (name, rest) = line.split_at(end);
    if name.is_empty() {
        return None;
    }
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
    let Some(quoted) = rest.strip_prefix('\'') else {
        let value = rest.split(|c: char| c == '#' || c.is_whitespace()).next()?;
        return Some((name.to_ascii_lowercase(), value.to_owned()));
    };
    let mut value = String::new();
    let mut chars = quoted.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' if chars.next_if_eq(&'\'').is_none() => break,
            '\\' => value.extend(chars.next()),
            c => value.push(c),
        }
    }
    Some((name.to_ascii_lowercase(), value))
}

/// The paths `pattern` names, sorted. One with no wildcard is itself, there or not.
///
/// # Errors
///
/// A folder that is there and can't be listed, or more matches than the cap.
pub(super) fn expand(files: &dyn Files, pattern: &Path) -> Result<Vec<PathBuf>, Unreadable> {
    let mut found = vec![PathBuf::from("/")];
    let mut is_wild = false;
    for part in pattern.components() {
        let Component::Normal(segment) = part else {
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
        let wanted = glob::Pattern::new(&segment).map_err(|_| Unreadable::Error)?;
        let mut next = Vec::new();
        for dir in &found {
            match files.list(dir) {
                Ok(names) => {
                    let names = names
                        .iter()
                        .filter(|name| wanted.matches_with(name, SEGMENT));
                    next.extend(names.map(|name| dir.join(name)));
                }
                Err(Unreadable::NotFound) => {}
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
    use super::*;

    /// One folder of `names`, none ending in `.conf`, and a config that lists it `times` over.
    struct Folder {
        names: usize,
        line: String,
        times: usize,
        listed: Cell<usize>,
    }

    impl Files for Folder {
        fn text(&self, path: &Path, _: &[String]) -> Result<String, Unreadable> {
            if path.ends_with("main") {
                Ok(self.line.repeat(self.times))
            } else {
                Err(Unreadable::NotFound)
            }
        }

        fn certificate(&self, _: &Path) -> Result<Vec<u8>, Unreadable> {
            Err(Unreadable::NotFound)
        }

        fn list(&self, _: &Path) -> Result<Vec<String>, Unreadable> {
            self.listed.update(|listed| listed + 1);
            Ok((0..self.names).map(|n| format!("n{n}")).collect())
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
            let files = Folder {
                names: 0,
                line: format!("Define LATE\n<IfDefine {test}>\nSSLProtocol all\n</IfDefine>\n"),
                times: 1,
                listed: Cell::new(0),
            };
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
            let files = Folder {
                names: 0,
                line: text.to_owned(),
                times: 1,
                listed: Cell::new(0),
            };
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
    }

    #[test]
    fn a_folder_listed_over_and_over_ends_the_read() {
        let cases = [
            (Syntax::KeyValue, "include_dir '/many'\n", 1),
            (Syntax::Nginx, "include /many/*.conf;\n", 1),
            (Syntax::Apache, "IncludeOptional /many\n", 2),
        ];
        for (syntax, line, lists) in cases {
            for (names, times, most) in [(5_000, 1_000, MAX_LISTED / 5_000), (0, 3, 3 * lists)] {
                let files = Folder {
                    names,
                    line: line.to_owned(),
                    times,
                    listed: Cell::new(0),
                };
                let config = Path::new("/etc/main");
                let tree = Tree::read(&files, syntax, &[], config, None, None, || Ok(None));
                let is_cut = tree.faults.contains(&Unreadable::TooLarge);
                assert_eq!(is_cut, names > 0, "{syntax:?}, {names} names");
                assert!(files.listed.get() <= most, "{syntax:?}: {:?}", files.listed);
            }
        }
    }
}
