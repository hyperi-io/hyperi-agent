// Project:   hyperi-agent
// File:      crates/agent-core/src/catalogue/conf.rs
// Purpose:   The config readers every service definition shares: words, lines, brace blocks, includes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The config readers every service definition shares.
//!
//! A config is read as settings (a name, a value and the section it sits in), with each
//! `include` followed in place so a later file can override an earlier one. Brace formats
//! (nginx, BIND) are read as a tree by [`parse_blocks`].

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use super::probe::{Probe, Unread};

/// Most files one config may pull in through includes.
const MAX_FILES: usize = 300;
/// Most text one config and its includes may total.
const MAX_TOTAL_BYTES: usize = 16 << 20;
/// Deepest include nesting followed.
const MAX_DEPTH: usize = 16;
/// Most files one include pattern may name.
const MAX_MATCHES: usize = 500;
/// Deepest block nesting parsed.
const MAX_BLOCK_DEPTH: usize = 64;

/// One setting of a config: its name, the rest of its line, and the section it sits in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    /// The section header it follows, or empty.
    pub section: String,
    /// As written.
    pub name: String,
    /// The value, trimmed.
    pub value: String,
}

/// What one logical line of a config is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// Nothing the readers use.
    Skip,
    /// A section header: the settings after it are in this section.
    Section(String),
    /// A setting.
    Setting(String, String),
    /// Files to read in place. `required` makes a pattern that matches nothing a note.
    Include {
        /// Absolute path patterns, each tried in turn.
        patterns: Vec<PathBuf>,
        /// Whether a miss is worth a note.
        required: bool,
    },
}

/// What reading a config and its includes passed over.
#[derive(Debug, Default)]
pub struct Passed {
    /// An unreadable file, a loop, a cap reached.
    pub notes: Vec<String>,
    /// A file not read because it fails the file trust check, and why.
    pub refused: Vec<String>,
}

/// Reads a config and the files it includes.
pub struct Reader<'a> {
    host: &'a dyn Probe,
    seen: HashSet<PathBuf>,
    bytes: usize,
    /// What was passed over.
    pub passed: Passed,
}

impl<'a> Reader<'a> {
    /// A reader over `host`.
    #[must_use]
    pub fn new(host: &'a dyn Probe) -> Self {
        Self {
            host,
            seen: HashSet::new(),
            bytes: 0,
            passed: Passed::default(),
        }
    }

    /// The settings of `root` and its includes. `classify` reads each logical line, given the
    /// file it is in.
    pub fn settings(
        &mut self,
        root: &Path,
        comments: &str,
        classify: &mut dyn FnMut(&Path, &str) -> Item,
    ) -> Vec<Setting> {
        let mut out = Vec::new();
        self.file(root, comments, classify, 0, &mut out);
        out
    }

    fn file(
        &mut self,
        path: &Path,
        comments: &str,
        classify: &mut dyn FnMut(&Path, &str) -> Item,
        depth: usize,
        out: &mut Vec<Setting>,
    ) {
        if depth > MAX_DEPTH {
            self.passed.notes.push(format!(
                "{}: includes nest deeper than {MAX_DEPTH}",
                path.display()
            ));
            return;
        }
        let Some(text) = self.read_once(path) else {
            return;
        };
        let mut section = String::new();
        for line in logical_lines(&text, comments) {
            match classify(path, &line) {
                Item::Skip => {}
                Item::Section(name) => section = name,
                Item::Setting(name, value) => out.push(Setting {
                    section: section.clone(),
                    name,
                    value,
                }),
                Item::Include { patterns, required } => {
                    let files = self.expand_all(&patterns);
                    if files.is_empty() && required {
                        self.passed.notes.push(format!(
                            "{}: an include matches no file: {}",
                            path.display(),
                            patterns
                                .first()
                                .map_or(String::new(), |p| p.display().to_string())
                        ));
                    }
                    for file in files {
                        self.file(&file, comments, classify, depth + 1, out);
                    }
                }
            }
        }
    }

    /// The first of `patterns` that names files.
    pub fn expand_all(&self, patterns: &[PathBuf]) -> Vec<PathBuf> {
        patterns
            .iter()
            .map(|pattern| expand(self.host, pattern))
            .find(|files| !files.is_empty())
            .unwrap_or_default()
    }

    /// The text of `path`, once: a file already read, over the cap, unreadable or failing the
    /// file trust check is `None`.
    pub fn read_once(&mut self, path: &Path) -> Option<String> {
        if !self.seen.insert(path.to_path_buf()) {
            return None;
        }
        if self.seen.len() > MAX_FILES {
            self.passed.notes.push(format!(
                "more than {MAX_FILES} files included: {} not read",
                path.display()
            ));
            return None;
        }
        match self.host.read_text(path) {
            Ok(text) if self.bytes + text.len() > MAX_TOTAL_BYTES => {
                self.passed.notes.push(format!(
                    "more than {MAX_TOTAL_BYTES} bytes of config: {} not read",
                    path.display()
                ));
                None
            }
            Ok(text) => {
                self.bytes += text.len();
                Some(text)
            }
            Err(Unread::Untrusted(why)) => {
                self.passed.refused.push(format!(
                    "config file {} not read: it fails the file trust check: {why}",
                    path.display()
                ));
                None
            }
            Err(why @ Unread::Failed(_)) => {
                self.passed.notes.push(format!("{}: {why}", path.display()));
                None
            }
        }
    }
}

/// The lines of `text`, comment lines dropped and a trailing backslash joining the next line.
/// `comments` holds the characters that start a comment line.
#[must_use]
pub fn logical_lines(text: &str, comments: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut pending = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if pending.is_empty() && line.chars().next().is_some_and(|c| comments.contains(c)) {
            continue;
        }
        if let Some(head) = line.strip_suffix('\\') {
            pending.push_str(head);
            pending.push(' ');
            continue;
        }
        pending.push_str(line);
        if !pending.trim().is_empty() {
            lines.push(pending.trim().to_owned());
        }
        pending.clear();
    }
    if !pending.trim().is_empty() {
        lines.push(pending.trim().to_owned());
    }
    lines
}

/// The words of a line, split on white space. A word may be quoted with `"` or `'`, and a
/// backslash makes the next character literal.
#[must_use]
pub fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (_, '\\') => {
                if let Some(next) = chars.next() {
                    word.push(next);
                    started = true;
                }
            }
            (None, '"' | '\'') => {
                quote = Some(c);
                started = true;
            }
            (None, c) if c.is_whitespace() => {
                if started {
                    out.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            (_, c) => {
                word.push(c);
                started = true;
            }
        }
    }
    if started {
        out.push(word);
    }
    out
}

/// A name and value split at the first `=`, each trimmed, and the value unquoted when it is
/// wrapped in one pair of quotes.
#[must_use]
pub fn name_value(line: &str) -> Option<(String, String)> {
    let (name, value) = line.split_once('=')?;
    Some((name.trim().to_owned(), unquote(value.trim())))
}

/// `text` without one surrounding pair of matching quotes.
#[must_use]
pub fn unquote(text: &str) -> String {
    for quote in ['"', '\''] {
        if let Some(inner) = text.strip_prefix(quote).and_then(|t| t.strip_suffix(quote)) {
            return inner.to_owned();
        }
    }
    text.to_owned()
}

/// Whether `name` fits `pattern`, where `*` is any run, `?` is one character and `[abc]`,
/// `[a-z]` and `[!a]` are classes. A leading `.` in `name` needs a leading `.` in `pattern`.
#[must_use]
pub fn wildcard(pattern: &str, name: &str) -> bool {
    if name.starts_with('.') && !pattern.starts_with('.') {
        return false;
    }
    let (p, n): (Vec<char>, Vec<char>) = (pattern.chars().collect(), name.chars().collect());
    let (mut pi, mut ni) = (0, 0);
    let mut backtrack: Option<(usize, usize)> = None;
    while ni < n.len() {
        let step = match p.get(pi) {
            Some('*') => {
                backtrack = Some((pi, ni));
                pi += 1;
                continue;
            }
            Some('?') => Some(1),
            Some('[') => class_len(&p[pi..], n[ni]),
            Some(c) if *c == n[ni] => Some(1),
            _ => None,
        };
        match (step, backtrack) {
            (Some(len), _) => {
                pi += len;
                ni += 1;
            }
            (None, Some((star, at))) => {
                pi = star + 1;
                ni = at + 1;
                backtrack = Some((star, at + 1));
            }
            (None, None) => return false,
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

/// How many pattern characters a `[...]` class at the start of `p` takes when it matches `c`.
fn class_len(p: &[char], c: char) -> Option<usize> {
    let close = p.iter().skip(2).position(|x| *x == ']')? + 2;
    let body = &p[1..close];
    let (negated, body) = match body.first() {
        Some('!' | '^') => (true, &body[1..]),
        _ => (false, body),
    };
    let mut hit = false;
    let mut i = 0;
    while i < body.len() {
        if body.get(i + 1) == Some(&'-') && i + 2 < body.len() {
            hit |= (body[i]..=body[i + 2]).contains(&c);
            i += 3;
        } else {
            hit |= body[i] == c;
            i += 1;
        }
    }
    (hit != negated).then_some(close + 1)
}

/// Whether a path segment holds a wildcard.
fn has_wildcard(segment: &str) -> bool {
    segment.contains(['*', '?', '['])
}

/// The files and folders `pattern` names, sorted. Only an absolute pattern matches, and a
/// wildcard may sit in any segment.
#[must_use]
pub fn expand(host: &dyn Probe, pattern: &Path) -> Vec<PathBuf> {
    if !pattern.is_absolute() {
        return Vec::new();
    }
    let mut current = vec![PathBuf::from("/")];
    for part in pattern.components() {
        let Component::Normal(segment) = part else {
            continue;
        };
        let segment = segment.to_string_lossy();
        let mut next = Vec::new();
        for dir in &current {
            if has_wildcard(&segment) {
                for name in host.list_dir(dir).unwrap_or_default() {
                    if wildcard(&segment, &name) {
                        next.push(dir.join(name));
                    }
                }
            } else {
                next.push(dir.join(segment.as_ref()));
            }
        }
        next.truncate(MAX_MATCHES);
        current = next;
    }
    current.retain(|path| host.exists(path));
    current.sort();
    current
}

/// What [`substitute`] does with a variable the lookup does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unset {
    /// Leave it as written.
    Keep,
    /// Replace it with nothing, as a shell does.
    Empty,
    /// Give up: the whole text is `None`.
    Fail,
}

/// `text` with each `$name` and `${name}` replaced by `lookup`. A `${` that never closes, and a
/// `$` with no name, stay as written.
#[must_use]
pub fn substitute(
    text: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
    unset: Unset,
) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let (name, tail) = if let Some(braced) = after.strip_prefix('{') {
            let Some(parts) = braced.split_once('}') else {
                out.push_str(&rest[at..]);
                return Some(out);
            };
            parts
        } else {
            let end = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            (&after[..end], &after[end..])
        };
        match (lookup(name), unset) {
            (Some(value), _) => out.push_str(&value),
            (None, _) if name.is_empty() => out.push('$'),
            (None, Unset::Empty) => {}
            (None, Unset::Keep) => out.push_str(&rest[at..rest.len() - tail.len()]),
            (None, Unset::Fail) => return None,
        }
        rest = tail;
    }
    out.push_str(rest);
    Some(out)
}

/// `path` made absolute against `base`, with no `..` or `.` left in it.
#[must_use]
pub fn resolve(base: &Path, path: &str) -> PathBuf {
    let joined = if path.starts_with('/') {
        PathBuf::from(path)
    } else {
        base.join(path)
    };
    let mut out = PathBuf::new();
    for part in joined.components() {
        match part {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// The folder `path` is in, or the root for a path with none.
#[must_use]
pub fn dir_of(path: &Path) -> &Path {
    path.parent().unwrap_or_else(|| Path::new("/"))
}

/// Whether the file name `name` ends in `.ext`, in any case.
#[must_use]
pub fn has_extension(name: &str, ext: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|found| found.eq_ignore_ascii_case(ext))
}

/// A statement of a brace format: `name args... ;` or `name args... { children }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// The first word.
    pub name: String,
    /// The words after it.
    pub args: Vec<String>,
    /// The statements inside its braces, empty for a statement ending in `;`.
    pub children: Vec<Self>,
    /// Whether it opened a block.
    pub block: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    Semi,
    Open,
    Close,
}

/// The statements of a brace format. `c_comments` also reads `//` and `/* */` comments, as
/// BIND does, and `#` always starts one.
///
/// # Errors
///
/// A quote or comment that never ends, an unbalanced brace, or nesting past 64 levels.
pub fn parse_blocks(text: &str, c_comments: bool) -> Result<Vec<Node>, String> {
    let tokens = tokenize(text, c_comments)?;
    let mut at = 0;
    let nodes = block(&tokens, &mut at, 0)?;
    if at < tokens.len() {
        return Err("a `}` has no matching `{`".into());
    }
    Ok(nodes)
}

fn tokenize(text: &str, c_comments: bool) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = text.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        match c {
            c if c.is_whitespace() => i += 1,
            '#' => i = skip_line(&chars, i),
            '/' if c_comments && next == Some('/') => i = skip_line(&chars, i),
            '/' if c_comments && next == Some('*') => {
                let end = (i + 2..chars.len().saturating_sub(1))
                    .find(|&j| chars[j] == '*' && chars[j + 1] == '/')
                    .ok_or("a /* comment never ends")?;
                i = end + 2;
            }
            ';' => {
                tokens.push(Token::Semi);
                i += 1;
            }
            '{' => {
                tokens.push(Token::Open);
                i += 1;
            }
            '}' => {
                tokens.push(Token::Close);
                i += 1;
            }
            _ => {
                let (word, end) = word_at(&chars, i)?;
                tokens.push(Token::Word(word));
                i = end;
            }
        }
    }
    Ok(tokens)
}

fn skip_line(chars: &[char], from: usize) -> usize {
    chars[from..]
        .iter()
        .position(|c| *c == '\n')
        .map_or(chars.len(), |n| from + n)
}

/// The word starting at `from` and where it ends. A `${name}` stays inside the word.
fn word_at(chars: &[char], from: usize) -> Result<(String, usize), String> {
    let mut word = String::new();
    let mut i = from;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '"' | '\'' => {
                i += 1;
                loop {
                    match chars.get(i) {
                        None => return Err(format!("a {c} quote never ends")),
                        Some('\\') if i + 1 < chars.len() => {
                            word.push(chars[i + 1]);
                            i += 2;
                        }
                        Some(q) if *q == c => break,
                        Some(other) => {
                            word.push(*other);
                            i += 1;
                        }
                    }
                }
                i += 1;
            }
            '$' if chars.get(i + 1) == Some(&'{') => {
                let end = chars[i..]
                    .iter()
                    .position(|x| *x == '}')
                    .map_or(chars.len(), |n| i + n + 1);
                word.extend(&chars[i..end]);
                i = end;
            }
            '\\' if i + 1 < chars.len() => {
                word.push(chars[i + 1]);
                i += 2;
            }
            c if c.is_whitespace() || matches!(c, ';' | '{' | '}') => break,
            c => {
                word.push(c);
                i += 1;
            }
        }
    }
    Ok((word, i))
}

fn block(tokens: &[Token], at: &mut usize, depth: usize) -> Result<Vec<Node>, String> {
    if depth > MAX_BLOCK_DEPTH {
        return Err(format!("blocks nest deeper than {MAX_BLOCK_DEPTH}"));
    }
    let mut nodes = Vec::new();
    let mut words: Vec<String> = Vec::new();
    while let Some(token) = tokens.get(*at) {
        match token {
            Token::Word(w) => {
                words.push(w.clone());
                *at += 1;
            }
            Token::Semi => {
                push_node(&mut nodes, &mut words, Vec::new(), false);
                *at += 1;
            }
            Token::Open => {
                *at += 1;
                let children = block(tokens, at, depth + 1)?;
                if tokens.get(*at) != Some(&Token::Close) {
                    return Err("a `{` has no matching `}`".into());
                }
                *at += 1;
                push_node(&mut nodes, &mut words, children, true);
            }
            Token::Close => break,
        }
    }
    push_node(&mut nodes, &mut words, Vec::new(), false);
    Ok(nodes)
}

fn push_node(nodes: &mut Vec<Node>, words: &mut Vec<String>, children: Vec<Node>, block: bool) {
    if words.is_empty() {
        return;
    }
    let mut taken = std::mem::take(words).into_iter();
    if let Some(name) = taken.next() {
        nodes.push(Node {
            name,
            args: taken.collect(),
            children,
            block,
        });
    }
}

/// Walks the statements of a brace format and everything it includes, and returns what was
/// passed over.
///
/// Each `include` is followed in place, a relative one read against `root`'s folder. `visit`
/// gets a statement and the names of the blocks around it.
pub fn walk_blocks(
    host: &dyn Probe,
    root: &Path,
    c_comments: bool,
    visit: &mut dyn FnMut(&Node, &[String]),
) -> Passed {
    let mut reader = Reader::new(host);
    let base = root
        .parent()
        .map_or_else(|| PathBuf::from("/"), Path::to_path_buf);
    walk_file(
        &mut reader,
        root,
        &base,
        c_comments,
        &mut Vec::new(),
        0,
        visit,
    );
    reader.passed
}

fn walk_file(
    reader: &mut Reader<'_>,
    path: &Path,
    base: &Path,
    c_comments: bool,
    context: &mut Vec<String>,
    depth: usize,
    visit: &mut dyn FnMut(&Node, &[String]),
) {
    if depth > MAX_DEPTH {
        reader.passed.notes.push(format!(
            "{}: includes nest deeper than {MAX_DEPTH}",
            path.display()
        ));
        return;
    }
    let Some(text) = reader.read_once(path) else {
        return;
    };
    match parse_blocks(&text, c_comments) {
        Ok(nodes) => walk_nodes(reader, &nodes, base, c_comments, context, depth, visit),
        Err(why) => reader
            .passed
            .notes
            .push(format!("{}: {why}", path.display())),
    }
}

fn walk_nodes(
    reader: &mut Reader<'_>,
    nodes: &[Node],
    base: &Path,
    c_comments: bool,
    context: &mut Vec<String>,
    depth: usize,
    visit: &mut dyn FnMut(&Node, &[String]),
) {
    for node in nodes {
        if node.name == "include" && !node.block {
            for pattern in &node.args {
                let files = reader.expand_all(&[resolve(base, pattern)]);
                for file in files {
                    walk_file(reader, &file, base, c_comments, context, depth + 1, visit);
                }
            }
            continue;
        }
        visit(node, context);
        if node.block {
            context.push(node.name.clone());
            walk_nodes(
                reader,
                &node.children,
                base,
                c_comments,
                context,
                depth,
                visit,
            );
            context.pop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards_match_like_a_shell_glob() {
        let cases = [
            ("*.conf", "a.conf", true),
            ("*.conf", "a.conf.bak", false),
            ("*.conf", ".hidden.conf", false),
            (".*.conf", ".hidden.conf", true),
            ("a?c", "abc", true),
            ("a?c", "ac", false),
            ("[ab]*", "bz", true),
            ("[!ab]*", "bz", false),
            ("[a-c]x", "bx", true),
            ("[a-c]x", "dx", false),
            ("*a*b", "xxaxxb", true),
            ("*a*b", "xxaxxc", false),
            ("", "", true),
            ("", "a", false),
            ("[", "[", false),
        ];
        for (pattern, name, want) in cases {
            assert_eq!(wildcard(pattern, name), want, "{pattern} on {name}");
        }
    }

    #[test]
    fn words_split_on_space_with_quotes_and_escapes() {
        let cases: [(&str, Vec<&str>); 6] = [
            ("a b  c", vec!["a", "b", "c"]),
            (
                r#"CustomLog "/var/log/a b.log" combined"#,
                vec!["CustomLog", "/var/log/a b.log", "combined"],
            ),
            ("x 'y z'", vec!["x", "y z"]),
            (r"a\ b c", vec!["a b", "c"]),
            (r#"e "" f"#, vec!["e", "", "f"]),
            ("", vec![]),
        ];
        for (line, want) in cases {
            assert_eq!(words(line), want, "{line}");
        }
    }

    #[test]
    fn logical_lines_drop_comments_and_join_continuations() {
        let text = "# c\n a \\\n b\n\n; also\nc\n";
        assert_eq!(logical_lines(text, "#;"), ["a  b", "c"]);
        assert_eq!(logical_lines("a\n; x\n", "#"), ["a", "; x"]);
    }

    #[test]
    fn blocks_parse_nested_statements_comments_and_quotes() {
        let text = "user x;\n# c\nhttp {\n  access_log \"/v/a b.log\" main; # t\n  server { error_log ${root}/e.log; }\n}\n";
        let nodes = parse_blocks(text, false).unwrap();
        assert_eq!(nodes.len(), 2);
        let http = &nodes[1];
        assert!(http.block);
        assert_eq!(http.children[0].args, ["/v/a b.log", "main"]);
        assert_eq!(http.children[1].children[0].args, ["${root}/e.log"]);

        let bind = "// c\nlogging { /* x */ channel a { file \"/l\" versions 3; }; category default { a; }; };";
        let nodes = parse_blocks(bind, true).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].children[0].children[0].name, "file");
    }

    #[test]
    fn blocks_refuse_bad_input_by_naming_it() {
        for (text, why) in [
            ("a {", "no matching `}`"),
            ("}", "no matching `{`"),
            ("a \"x", "quote never ends"),
            ("/* x", "never ends"),
        ] {
            let got = parse_blocks(text, true).unwrap_err();
            assert!(got.contains(why), "{text}: {got}");
        }
        let deep = "a{".repeat(100);
        assert!(
            parse_blocks(&deep, false)
                .unwrap_err()
                .contains("nest deeper")
        );
    }

    #[test]
    fn variables_are_substituted_and_an_unknown_one_is_kept_emptied_or_fatal() {
        let lookup = |name: &str| (name == "DIR").then(|| "/v".to_owned());
        let cases = [
            ("${DIR}/a $DIR/b", Unset::Fail, Some("/v/a /v/b")),
            ("${NOPE}/a", Unset::Keep, Some("${NOPE}/a")),
            ("$NOPE/a", Unset::Keep, Some("$NOPE/a")),
            ("${NOPE}/a", Unset::Empty, Some("/a")),
            ("${NOPE}/a", Unset::Fail, None),
            ("${open", Unset::Fail, Some("${open")),
            ("cost $ 5", Unset::Fail, Some("cost $ 5")),
        ];
        for (text, unset, want) in cases {
            assert_eq!(substitute(text, &lookup, unset).as_deref(), want, "{text}");
        }
    }

    #[test]
    fn a_path_is_resolved_against_a_base_without_dots() {
        let base = Path::new("/etc/nginx");
        assert_eq!(
            resolve(base, "conf.d/x.conf"),
            Path::new("/etc/nginx/conf.d/x.conf")
        );
        assert_eq!(resolve(base, "../a/./b"), Path::new("/etc/a/b"));
        assert_eq!(resolve(base, "/abs"), Path::new("/abs"));
    }
}
